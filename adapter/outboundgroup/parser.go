package outboundgroup

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/dlclark/regexp2"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
)

var (
	errFormat            = errors.New("format error")
	errType              = errors.New("unsupported type")
	errMissProxy         = errors.New("`use` or `proxies` missing")
	errDuplicateProvider = errors.New("duplicate provider name")
)

type GroupCommonOption struct {
	Name                string   `group:"name"`
	Type                string   `group:"type"`
	Proxies             []string `group:"proxies,omitempty"`
	Use                 []string `group:"use,omitempty"`
	URL                 string   `group:"url,omitempty"`
	Interval            int      `group:"interval,omitempty"`
	TestTimeout         int      `group:"timeout,omitempty"`
	MaxFailedTimes      int      `group:"max-failed-times,omitempty"`
	EmptyFallback       string   `group:"empty-fallback,omitempty"`
	Lazy                bool     `group:"lazy,omitempty"`
	DisableUDP          bool     `group:"disable-udp,omitempty"`
	Filter              string   `group:"filter,omitempty"`
	ExcludeFilter       string   `group:"exclude-filter,omitempty"`
	ExcludeType         string   `group:"exclude-type,omitempty"`
	ExpectedStatus      string   `group:"expected-status,omitempty"`
	IncludeAll          bool     `group:"include-all,omitempty"`
	IncludeAllProxies   bool     `group:"include-all-proxies,omitempty"`
	IncludeAllProviders bool     `group:"include-all-providers,omitempty"`
	Hidden              bool     `group:"hidden,omitempty"`
	Icon                string   `group:"icon,omitempty"`
}

func ParseProxyGroup(config map[string]any, proxyMap map[string]C.Proxy, providersMap map[string]P.ProxyProvider, AllProxies []string, AllProviders []string) (ProxyGroup, error) {
	decoder := structure.NewDecoder(structure.Option{TagName: "group", WeaklyTypedInput: true})

	// Vane option spellings are validated and normalized before any decode:
	// the weakly-typed decoder would otherwise reinterpret a decimal
	// string like "010" as octal eight on its way into an int field.
	if isVaneGroupConfig(config) {
		normalized, err := validateVaneOptionValues(config)
		if err != nil {
			return nil, err
		}
		config = normalized
	}

	groupOption := GroupCommonOption{
		Lazy: true,
	}
	if err := decoder.Decode(config, &groupOption); err != nil {
		return nil, errFormat
	}

	if groupOption.Type == "" || groupOption.Name == "" {
		return nil, errFormat
	}

	if _, ok := config["routing-mark"]; ok {
		log.Errorln("The group [%s] with routing-mark configuration was removed, please set it directly on the proxy instead", groupOption.Name)
	}
	if _, ok := config["interface-name"]; ok {
		log.Errorln("The group [%s] with interface-name configuration was removed, please set it directly on the proxy instead", groupOption.Name)
	}
	if _, ok := config["dialer-proxy"]; ok {
		log.Errorln("The group [%s] with dialer-proxy configuration is not allowed, please set it directly on the proxy instead", groupOption.Name)
	}

	groupName := groupOption.Name

	if groupOption.EmptyFallback == "" {
		groupOption.EmptyFallback = "COMPATIBLE"
	}
	emptyFallback, ok := proxyMap[groupOption.EmptyFallback]
	if !ok {
		return nil, fmt.Errorf("%s: empty fallback proxy '%s' not found", groupName, groupOption.EmptyFallback)
	}
	if _, ok := emptyFallback.Adapter().(ProxyGroup); ok { // strictly forbidden to fill in a proxy group for empty-fallback
		return nil, fmt.Errorf("%s: empty fallback proxy '%s' not found", groupName, groupOption.EmptyFallback)
	}

	providers := []P.ProxyProvider{}

	if groupOption.IncludeAll {
		groupOption.IncludeAllProviders = true
		groupOption.IncludeAllProxies = true
	}

	if groupOption.IncludeAllProviders {
		groupOption.Use = AllProviders
	}
	if groupOption.IncludeAllProxies {
		if groupOption.Filter != "" {
			var filterRegs []*regexp2.Regexp
			for _, filter := range strings.Split(groupOption.Filter, "`") {
				filterReg := regexp2.MustCompile(filter, regexp2.None)
				filterRegs = append(filterRegs, filterReg)
			}
			for _, p := range AllProxies {
				for _, filterReg := range filterRegs {
					if mat, _ := filterReg.MatchString(p); mat {
						groupOption.Proxies = append(groupOption.Proxies, p)
					}
				}
			}
		} else {
			groupOption.Proxies = append(groupOption.Proxies, AllProxies...)
		}
		if len(groupOption.Proxies) == 0 && len(groupOption.Use) == 0 {
			groupOption.Proxies = []string{groupOption.EmptyFallback}
		}
	}

	if len(groupOption.Proxies) == 0 && len(groupOption.Use) == 0 {
		return nil, fmt.Errorf("%s: %w", groupName, errMissProxy)
	}

	expectedStatus, err := utils.NewUnsignedRanges[uint16](groupOption.ExpectedStatus)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", groupName, err)
	}

	status := strings.TrimSpace(groupOption.ExpectedStatus)
	if status == "" {
		status = "*"
	}
	groupOption.ExpectedStatus = status
	// Vane must resolve its interval before registering any provider task.
	// A provider can intentionally start with auto health checks disabled, and
	// the group registration is what enables the concrete URL used by ranking.
	if groupOption.Type == "vane" && groupOption.Interval == 0 {
		groupOption.Interval = 300
	}

	if len(groupOption.Use) != 0 {
		PDs, err := getProviders(providersMap, groupOption.Use)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		// if test URL is empty, use the first health check URL of providers
		if groupOption.URL == "" {
			for _, pd := range PDs {
				if pd.HealthCheckURL() != "" {
					groupOption.URL = pd.HealthCheckURL()
					break
				}
			}
			if groupOption.URL == "" {
				groupOption.URL = C.DefaultTestURL
			}
		} else if groupOption.Type != "vane" {
			addTestUrlToProviders(PDs, groupOption.URL, expectedStatus, groupOption.Filter, uint(groupOption.Interval))
		}
		providers = append(providers, PDs...)
	}

	if len(groupOption.Proxies) != 0 {
		ps, err := getProxies(proxyMap, groupOption.Proxies)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		if _, ok := providersMap[groupName]; ok {
			return nil, fmt.Errorf("%s: %w", groupName, errDuplicateProvider)
		}

		if groupOption.URL == "" {
			groupOption.URL = C.DefaultTestURL
		}

		// select don't need auto health check
		if groupOption.Type != "select" && groupOption.Type != "relay" {
			if groupOption.Interval == 0 {
				groupOption.Interval = 300
			}
		}

		hc := provider.NewHealthCheck(ps, groupOption.URL, uint(groupOption.TestTimeout), uint(groupOption.Interval), groupOption.Lazy, expectedStatus)

		pd, err := provider.NewCompatibleProvider(groupName, ps, hc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", groupName, err)
		}

		providers = append([]P.ProxyProvider{pd}, providers...)
		providersMap[groupName] = pd
	}

	switch groupOption.Type {
	case "url-test":
		opt := URLTestOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewURLTest(groupOption, opt, emptyFallback, providers)
	case "select":
		opt := SelectorOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewSelector(groupOption, opt, emptyFallback, providers)
	case "fallback":
		opt := FallbackOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewFallback(groupOption, opt, emptyFallback, providers)
	case "load-balance":
		opt := LoadBalanceOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		return NewLoadBalance(groupOption, opt, emptyFallback, providers)
	case "vane":
		// Vane always ranks against one concrete health-check URL. Ensure
		// provider-only groups register the resolved URL as well; compatible
		// providers ignore duplicate tasks for their own URL.
		if groupOption.URL == "" {
			groupOption.URL = C.DefaultTestURL
		}
		addTestUrlToProviders(providers, groupOption.URL, expectedStatus, groupOption.Filter, uint(groupOption.Interval))
		if _, exists := config["prior-model"]; exists {
			return nil, errors.New("prior-model is not supported by vane")
		}
		opt := VaneOption{}
		err = decoder.Decode(config, &opt)
		if err != nil {
			return nil, err
		}
		if unknown := vaneUnknownOptionKeys(opt.Remain); len(unknown) > 0 {
			return nil, fmt.Errorf("vane group %q: unknown option(s): %s", groupName, strings.Join(unknown, ", "))
		}
		return NewVane(groupOption, opt, emptyFallback, providers)
	case "relay":
		return nil, fmt.Errorf("%w: The group [%s] with relay type was removed, please using dialer-proxy instead", errType, groupName)
	default:
		return nil, fmt.Errorf("%w: %s", errType, groupOption.Type)
	}
}

// validateVaneOptionValues rejects config spellings the weakly-typed decoder
// would silently reinterpret, before any vane option is decoded:
//
//   - Case-variant duplicate keys ("switch-margin" plus "Switch-Margin"):
//     the decoder consumes one spelling case-insensitively and parks the
//     other in Remain, where the known-key check lower-cased it and waved it
//     through — one of the two values silently won. Any two keys that differ
//     only by case are now an error, for common and vane keys alike.
//   - Explicit null on a vane key ("switch-margin:" with no value): the
//     decoder leaves the pointer nil, indistinguishable from an absent key,
//     so a half-written line silently ran on the default. Common keys keep
//     the upstream null behaviour; vane keys are ours to fail fast on.
//   - Weak-typed numerics: an octal/hex string ("010" decoded as 8), a
//     fractional float truncated into an int option (1.9 -> 1, -0.5 -> 0
//     slipping past the negative check), a bool option fed an integer, a
//     string option fed a number, a domain list fed numbers/nulls. Plain
//     decimal strings and integral floats (JSON configs) stay legal.
func isVaneGroupConfig(config map[string]any) bool {
	for key, value := range config {
		if strings.EqualFold(key, "type") {
			text, ok := value.(string)
			return ok && strings.EqualFold(strings.TrimSpace(text), "vane")
		}
	}
	return false
}

// validateVaneOptionValues returns a shallow copy of config with decimal
// string numerics rewritten to real numbers, so the decoder never gets to
// reinterpret them.
func validateVaneOptionValues(config map[string]any) (map[string]any, error) {
	seen := make(map[string]string, len(config))
	for key := range config {
		lower := strings.ToLower(key)
		if previous, ok := seen[lower]; ok && previous != key {
			return nil, fmt.Errorf("duplicate option keys %q and %q differ only by case", previous, key)
		}
		seen[lower] = key
	}
	// Canonical vane key -> the raw value, resolved case-insensitively so a
	// single "Switch-Margin" spelling (which the decoder accepts) is checked
	// exactly like the canonical one.
	byLower := make(map[string]any, len(config))
	keyByLower := make(map[string]string, len(config))
	for key, value := range config {
		byLower[strings.ToLower(key)] = value
		keyByLower[strings.ToLower(key)] = key
	}
	normalized := make(map[string]any, len(config))
	for key, value := range config {
		normalized[key] = value
	}
	normalizeInteger := func(key string) error {
		text, ok := byLower[key].(string)
		if !ok {
			return nil
		}
		number, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return fmt.Errorf("option %q must be a decimal integer, got %q", key, text)
		}
		normalized[keyByLower[key]] = number
		return nil
	}
	// The common health-check knobs feed uint conversions on the vane path;
	// a negative or octal-spelled value must not wrap into a huge interval.
	for _, key := range []string{"interval", "timeout", "max-failed-times"} {
		value, present := byLower[key]
		if !present || value == nil {
			continue
		}
		if err := validateVaneIntegerOption(key, value); err != nil {
			return nil, err
		}
		if text, ok := value.(string); ok {
			if strings.HasPrefix(strings.TrimSpace(text), "-") {
				return nil, fmt.Errorf("option %q must not be negative", key)
			}
		} else if reflect.ValueOf(value).Kind() == reflect.Float32 || reflect.ValueOf(value).Kind() == reflect.Float64 {
			if reflect.ValueOf(value).Float() < 0 {
				return nil, fmt.Errorf("option %q must not be negative", key)
			}
		} else if isVaneIntKind(reflect.ValueOf(value).Kind()) && reflect.ValueOf(value).Int() < 0 {
			return nil, fmt.Errorf("option %q must not be negative", key)
		}
		if err := normalizeInteger(key); err != nil {
			return nil, err
		}
	}
	for _, key := range []string{
		"families", "hash-rules", "switch-margin", "target-cooldown",
		"state-ttl", "max-states", "exploration", "exploration-interval",
		"gray-failure-observation", "reconnect", "reconnect-domains",
		"demand-bps", "low-throughput-bps", "vane", "racing-url",
	} {
		value, present := byLower[key]
		if !present {
			continue
		}
		if value == nil {
			return nil, fmt.Errorf("option %q must not be null (omit the key to take the default)", key)
		}
		var err error
		switch key {
		case "exploration", "gray-failure-observation", "reconnect", "vane":
			if _, ok := value.(bool); !ok {
				err = fmt.Errorf("option %q must be a boolean, got %T", key, value)
			}
		case "target-cooldown", "state-ttl", "max-states", "exploration-interval":
			err = validateVaneIntegerOption(key, value)
		case "switch-margin":
			err = validateVaneDecimalOption(key, value)
		case "demand-bps", "low-throughput-bps":
			err = validateVaneBandwidthOption(key, value)
		case "racing-url":
			if _, ok := value.(string); !ok {
				err = fmt.Errorf("option %q must be a string, got %T", key, value)
			}
		case "families", "hash-rules", "reconnect-domains":
			err = validateVaneStringListOption(key, value)
		}
		if err != nil {
			return nil, err
		}
		switch key {
		case "target-cooldown", "state-ttl", "max-states", "exploration-interval":
			if err := normalizeInteger(key); err != nil {
				return nil, err
			}
		case "switch-margin":
			if text, ok := value.(string); ok {
				number, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
				if err != nil {
					return nil, fmt.Errorf("option %q must be a decimal number, got %q", key, text)
				}
				normalized[keyByLower[key]] = number
			}
		}
	}
	return normalized, nil
}

func validateVaneIntegerOption(key string, value any) error {
	switch v := value.(type) {
	case string:
		if !isVaneDecimalInteger(v) {
			return fmt.Errorf("option %q must be a decimal integer, got %q", key, v)
		}
	case float32, float64:
		f := reflect.ValueOf(value).Float()
		if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f > float64(math.MaxInt64) || f < float64(math.MinInt64) {
			return fmt.Errorf("option %q must be a whole number, got %v", key, value)
		}
	default:
		kind := reflect.ValueOf(value).Kind()
		if !isVaneIntKind(kind) && !isVaneUintKind(kind) {
			return fmt.Errorf("option %q must be an integer, got %T", key, value)
		}
		if isVaneUintKind(kind) && reflect.ValueOf(value).Uint() > uint64(math.MaxInt64) {
			return fmt.Errorf("option %q is too large", key)
		}
	}
	return nil
}

func validateVaneDecimalOption(key string, value any) error {
	switch v := value.(type) {
	case string:
		if !isVaneDecimalNumber(v) {
			return fmt.Errorf("option %q must be a decimal number, got %q", key, v)
		}
	default:
		kind := reflect.ValueOf(value).Kind()
		if !isVaneIntKind(kind) && !isVaneUintKind(kind) && kind != reflect.Float32 && kind != reflect.Float64 {
			return fmt.Errorf("option %q must be a number, got %T", key, value)
		}
	}
	return nil
}

func validateVaneBandwidthOption(key string, value any) error {
	switch v := value.(type) {
	case string:
		// The suffix/decimal grammar itself is parseVaneBandwidth's job; it
		// rejects hex, underscores and non-integral bit counts.
		if _, err := parseVaneBandwidth(v); err != nil {
			return fmt.Errorf("option %q: %w", key, err)
		}
	default:
		kind := reflect.ValueOf(value).Kind()
		if !isVaneIntKind(kind) && !isVaneUintKind(kind) && kind != reflect.Float32 && kind != reflect.Float64 {
			return fmt.Errorf("option %q must be a number or a suffixed string, got %T", key, value)
		}
		if kind == reflect.Float32 || kind == reflect.Float64 {
			f := reflect.ValueOf(value).Float()
			if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f != math.Trunc(f) {
				return fmt.Errorf("option %q must be a whole non-negative bit count, got %v", key, value)
			}
		}
	}
	return nil
}

func validateVaneStringListOption(key string, value any) error {
	rv := reflect.ValueOf(value)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return fmt.Errorf("option %q must be a list of strings, got %T", key, value)
	}
	for i := 0; i < rv.Len(); i++ {
		element := rv.Index(i).Interface()
		if _, ok := element.(string); !ok {
			return fmt.Errorf("option %q entry %d must be a string, got %T", key, i, element)
		}
	}
	return nil
}

func isVaneIntKind(kind reflect.Kind) bool {
	switch kind {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return true
	}
	return false
}

func isVaneUintKind(kind reflect.Kind) bool {
	switch kind {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	}
	return false
}

// isVaneDecimalInteger accepts an optional sign and decimal digits only:
// "010" is ten here, never the decoder's octal eight, and "0x10" is an
// error instead of sixteen.
func isVaneDecimalInteger(text string) bool {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "+") || strings.HasPrefix(text, "-") {
		text = text[1:]
	}
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// isVaneDecimalNumber accepts plain decimal notation with an optional
// fraction/exponent. It deliberately excludes the spellings ParseFloat also
// accepts: hex floats, underscores, "NaN" and "Inf".
func isVaneDecimalNumber(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	i := 0
	if text[i] == '+' || text[i] == '-' {
		i++
	}
	digits := 0
	for i < len(text) && text[i] >= '0' && text[i] <= '9' {
		i++
		digits++
	}
	if i < len(text) && text[i] == '.' {
		i++
		for i < len(text) && text[i] >= '0' && text[i] <= '9' {
			i++
			digits++
		}
	}
	if digits == 0 {
		return false
	}
	if i < len(text) && (text[i] == 'e' || text[i] == 'E') {
		i++
		if i < len(text) && (text[i] == '+' || text[i] == '-') {
			i++
		}
		expDigits := 0
		for i < len(text) && text[i] >= '0' && text[i] <= '9' {
			i++
			expDigits++
		}
		if expDigits == 0 {
			return false
		}
	}
	return i == len(text)
}

// vaneKnownOptionKeys collects every `group` tag name a vane group config
// may legally carry: the common group keys plus the vane-specific ones. The
// set is derived from the structs, not hard-coded, so adding an option
// cannot silently become a "typo" and removing one cannot silently stay
// accepted. The three removed keys are included: the parser already warns
// about them explicitly above, and rejecting them here would change that
// warning into a load failure.
func vaneKnownOptionKeys() map[string]struct{} {
	known := map[string]struct{}{}
	for _, typ := range []reflect.Type{reflect.TypeOf(GroupCommonOption{}), reflect.TypeOf(VaneOption{})} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.Split(typ.Field(i).Tag.Get("group"), ",")[0]
			if name != "" {
				known[strings.ToLower(name)] = struct{}{}
			}
		}
	}
	for _, key := range []string{"routing-mark", "interface-name", "dialer-proxy"} {
		known[key] = struct{}{}
	}
	return known
}

// vaneUnknownOptionKeys returns the sorted remain keys that no known option
// consumes: typos and keys from another version, which used to load fine and
// run on defaults.
func vaneUnknownOptionKeys(remain map[string]any) []string {
	if len(remain) == 0 {
		return nil
	}
	known := vaneKnownOptionKeys()
	unknown := make([]string, 0, len(remain))
	for key := range remain {
		if _, ok := known[strings.ToLower(key)]; !ok {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	return unknown
}

func getProxies(mapping map[string]C.Proxy, list []string) ([]C.Proxy, error) {
	var ps []C.Proxy
	for _, name := range list {
		p, ok := mapping[name]
		if !ok {
			return nil, fmt.Errorf("'%s' not found", name)
		}
		ps = append(ps, p)
	}
	return ps, nil
}

func getProviders(mapping map[string]P.ProxyProvider, list []string) ([]P.ProxyProvider, error) {
	var ps []P.ProxyProvider
	for _, name := range list {
		p, ok := mapping[name]
		if !ok {
			return nil, fmt.Errorf("'%s' not found", name)
		}

		if p.VehicleType() == P.Compatible {
			return nil, fmt.Errorf("proxy group %s can't contains in `use`", name)
		}
		ps = append(ps, p)
	}
	return ps, nil
}

func addTestUrlToProviders(providers []P.ProxyProvider, url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	if len(providers) == 0 || len(url) == 0 {
		return
	}

	for _, pd := range providers {
		pd.RegisterHealthCheckTask(url, expectedStatus, filter, interval)
	}
}
