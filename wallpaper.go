package main

import (
	"time"

	"howett.net/plist"
)

// Tahoe stores the same native color choice in the user's wallpaper store
// and in the login window export. Only the store encodes the options as data.
func wallpaperFiles(files map[string][]byte, now time.Time) error {
	config, err := plist.Marshal(dict{
		"type":        "systemColor",
		"systemColor": dict{"blueViolet": dict{}},
	}, plist.BinaryFormat)

	if err != nil {
		return err
	}

	colorSpace, err := plist.Marshal("kCGColorSpaceGenericRGB", plist.BinaryFormat)
	if err != nil {
		return err
	}

	// These are Tahoe's Generic RGB option values for the solid preset.
	color := dict{
		"colorSpace": colorSpace,
		"components": []float64{65.0 / 255, 105.0 / 255, 170.0 / 255, 1},
	}

	values := dict{
		"color":     dict{"color": dict{"_0": dict{"color": color}}},
		"placement": dict{"picker": dict{"_0": dict{"id": "Crop"}}},
	}

	options := dict{"values": values}

	encodedOptions, err := plist.Marshal(options, plist.BinaryFormat)
	if err != nil {
		return err
	}

	choice := dict{
		"Provider":      "com.apple.wallpaper.choice.color",
		"Configuration": config,
		"Files":         []string{},
	}

	choices := []dict{choice}
	desktop := dict{
		"Choices":             choices,
		"EncodedOptionValues": encodedOptions,
		"Shuffle":             "$null",
	}

	// Leave the screen saver independent of the desktop and lock screen.
	idle := dict{
		"Choices":             []dict{{"Provider": "default", "Configuration": []byte{}, "Files": []string{}}},
		"EncodedOptionValues": "$null",
		"Shuffle":             "$null",
	}

	defaults := dict{
		"Type":    "individual",
		"Desktop": dict{"Content": desktop, "LastSet": now, "LastUse": now},
		"Idle":    dict{"Content": idle, "LastSet": now, "LastUse": now},
	}

	index := dict{
		"AllSpacesAndDisplays": defaults,
		"SystemDefault":        defaults,
		"Displays":             dict{},
		"Spaces":               dict{},
	}

	files["INDEX.PLS"], err = plist.Marshal(index, plist.BinaryFormat)
	if err != nil {
		return err
	}

	loginContent := dict{
		"Choices":      choices,
		"OptionValues": options,
		"Shuffle":      "$null",
		"UseAsDesktopWallpaperAndScreenSaverWallpaper": false,
	}

	files["META.PLS"], err = plist.Marshal(dict{"Content": loginContent}, plist.BinaryFormat)

	return err
}
