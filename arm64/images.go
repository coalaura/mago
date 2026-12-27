package arm64

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coalaura/mago/internal/ui"
)

const firmwareTypeChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// RestoreOS uses the same three reply shapes with different keys. Only
// PersonalizedData selects its own boolean property in Manifest.*.Info.
type firmwareGroup struct {
	list, flag, data string
}

var firmwareGroups = map[string]firmwareGroup{
	"EANData":          {"EANImageList", "IsEarlyAccessFirmware", "EANData"},
	"FUDData":          {"FUDImageList", "IsFUDFirmware", "FUDImageData"},
	"PersonalizedData": {"ImageList", "", "ImageData"},
}

func (group firmwareGroup) matches(entry any) bool {
	component, _ := entry.(dict)
	info, _ := component["Info"].(dict)

	return info[group.flag] == true
}

func (media *restoreMedia) firmwareImages(kind string, args dict, sign func(string, bool) ([]byte, error)) (dict, error) {
	group, ok := firmwareGroups[kind]
	if !ok {
		return nil, errors.New("unknown firmware image group")
	}

	if group.flag == "" {
		flag, _ := args["ImageType"].(string)
		if len(flag) <= 2 || len(flag) > 80 || !strings.HasPrefix(flag, "Is") || strings.Trim(flag, firmwareTypeChars) != "" {
			return nil, errors.New("missing or invalid firmware ImageType")
		}

		group.flag = flag
	}

	list, err := imageFlag(args, group.list)
	if err != nil {
		return nil, err
	}

	recovery, err := imageFlag(args, "IsRecoveryOS")
	if err != nil {
		return nil, err
	}

	identity := media.erase

	if recovery {
		identity = media.recovery
	}

	manifest, _ := identity["Manifest"].(dict)
	if len(manifest) == 0 {
		return nil, errors.New("missing firmware manifest")
	}

	personalize := func(name string) ([]byte, error) {
		ui.Debug("VMApple | personalizing %s %s (%s, recovery=%t)", kind, name, group.flag, recovery)

		data, err := sign(name, recovery)
		if err != nil {
			return nil, fmt.Errorf("personalizing %s: %w", name, err)
		}

		return data, nil
	}

	if value, single := args["ImageName"]; single && !list {
		name, _ := value.(string)
		if name == "" || !group.matches(manifest[name]) {
			return nil, fmt.Errorf("requested image is not in %s", group.flag)
		}

		data, err := personalize(name)
		if err != nil {
			return nil, err
		}

		ui.Debug("VMApple | serving %s %s (%d bytes)", kind, name, len(data))

		return dict{"ImageName": name, group.data: data}, nil
	}

	// Empty groups (e.g. EAN on VMA2) still need a list or dictionary.
	// Enumeration must not request a ticket or read an IPSW member.
	names := make([]string, 0, len(manifest))

	for name, entry := range manifest {
		if group.matches(entry) {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	if list {
		ui.Debug("VMApple | serving %s %s (%s, recovery=%t, %d images)", kind, group.list, group.flag, recovery, len(names))

		return dict{group.list: names}, nil
	}

	images := make(dict, len(names))
	size := 0

	for _, name := range names {
		data, err := personalize(name)
		if err != nil {
			return nil, err
		}

		images[name] = data
		size += len(data)
	}

	ui.Debug("VMApple | serving %s bulk (%s, recovery=%t, %d images, %d bytes)", kind, group.flag, recovery, len(images), size)

	return dict{group.data: images}, nil
}

func imageFlag(args dict, key string) (bool, error) {
	value, ok := args[key]
	if !ok {
		return false, nil
	}

	switch value {
	case true, uint64(1):
		return true, nil
	case false, uint64(0):
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s flag", key)
	}
}
