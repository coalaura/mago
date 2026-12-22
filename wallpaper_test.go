package main

import (
	"reflect"
	"testing"
	"time"

	"howett.net/plist"
)

func TestNewAccountAppearance(t *testing.T) {
	decode := func(data []byte) dict {
		t.Helper()

		var value dict

		_, err := plist.Unmarshal(data, &value)
		if err != nil {
			t.Fatal(err)
		}

		return value
	}

	prefs := decode(asset("assets/REGION.PLS"))
	if prefs["AppleInterfaceStyle"] != "Dark" || prefs["AppleInterfaceStyleSwitchesAutomatically"] != false || prefs["AppleLocale"] != "en_US" {
		t.Fatal("incorrect account defaults")
	}

	files := make(map[string][]byte, 2)

	err := wallpaperFiles(files, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	index := decode(files["INDEX.PLS"])
	loginContent := decode(files["META.PLS"])["Content"].(dict)

	if len(index["Displays"].(dict)) != 0 || len(index["Spaces"].(dict)) != 0 {
		t.Fatal("wallpaper must be independent of display and space IDs")
	}

	defaults := []string{"AllSpacesAndDisplays", "SystemDefault"}

	for _, key := range defaults {
		entry := index[key].(dict)
		desktop := entry["Desktop"].(dict)["Content"].(dict)
		choice := desktop["Choices"].([]any)[0].(dict)
		config := decode(choice["Configuration"].([]byte))
		options := decode(desktop["EncodedOptionValues"].([]byte))

		if choice["Provider"] != "com.apple.wallpaper.choice.color" || len(choice["Files"].([]any)) != 0 {
			t.Fatalf("%s: expected a native color without image files", key)
		}

		if config["type"] != "systemColor" || config["systemColor"].(dict)["blueViolet"] == nil {
			t.Fatalf("%s: expected native Blue Violet", key)
		}

		if !reflect.DeepEqual(loginContent["Choices"], desktop["Choices"]) || !reflect.DeepEqual(loginContent["OptionValues"], options) {
			t.Fatalf("%s: login export differs from desktop", key)
		}

		if entry["Type"] != "individual" || loginContent["UseAsDesktopWallpaperAndScreenSaverWallpaper"] != false {
			t.Fatalf("%s: screen saver must remain independent", key)
		}
	}
}
