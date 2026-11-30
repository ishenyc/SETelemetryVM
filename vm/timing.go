package vm

import (
	"errors"
	"math"
)

type FeatureTiming struct {
	T  float64 `json:"t"`
	AT float64 `json:"at,omitempty"`
}

type DeviceTiming struct {
	Total    float64                  `json:"total"`
	Features map[string]FeatureTiming `json:"features"`
}

func GenerateDeviceTiming(version, ordinal int, entropy *Entropy) (DeviceTiming, error) {
	if (version != 1 && version != 2) || ordinal < 0 {
		return DeviceTiming{}, errors.New("device_timing_input_invalid")
	}
	features := map[string]FeatureTiming{}
	instant := func(maximum float64) float64 { return precision(entropy.Decimal(0, maximum, 3)) }
	for _, name := range []string{"a", "b", "c", "d", "g", "h", "k", "l", "m"} {
		features[name] = FeatureTiming{T: instant(0.12)}
	}
	features["e"] = FeatureTiming{T: instant(0.5)}
	features["f"] = FeatureTiming{T: instant(0.15)}
	features["i"] = FeatureTiming{T: instant(map[bool]float64{true: 0.9, false: 0.2}[version == 1])}
	if version == 1 {
		features["j"] = FeatureTiming{T: precision(entropy.Decimal(55, 125, 3)), AT: precision(entropy.Decimal(35, 80, 3))}
		features["n"] = FeatureTiming{T: precision(entropy.Decimal(20, 60, 3)), AT: precision(entropy.Decimal(0.4, 1.5, 3))}
		features["o"] = FeatureTiming{T: precision(entropy.Decimal(8, 32, 3))}
	} else {
		cache := precision(entropy.Decimal(5, 15, 3))
		features["j"] = FeatureTiming{T: precision(cache + entropy.Decimal(0, 0.4, 3))}
		features["n"] = FeatureTiming{T: precision(cache + entropy.Decimal(0, 0.3, 3))}
		features["o"] = FeatureTiming{T: precision(cache + entropy.Decimal(0, 0.2, 3))}
	}
	longest := 0.0
	for _, value := range features {
		if value.T > longest {
			longest = value.T
		}
	}
	return DeviceTiming{Total: precision(longest + entropy.Decimal(0.1, 3, 3)), Features: features}, nil
}

func precision(value float64) float64 {
	if value == 0 {
		return 0
	}
	magnitude := math.Floor(math.Log10(math.Abs(value)))
	scale := math.Pow10(int(4 - magnitude))
	return math.Round(value*scale) / scale
}
