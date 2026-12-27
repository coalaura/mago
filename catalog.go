package main

import (
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

// Apple's public release catalog. Never query seed or customer beta channels.
const tahoeCatalog = "https://swscan.apple.com/content/catalogs/others/index-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-10.10-10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz"

type installer struct {
	Version   string `json:"version"`
	Build     string `json:"build"`
	URL       string `json:"url"`
	Size      int64  `json:"bytes"`
	Integrity string `json:"integrity_sha256,omitempty"`
}

type catalog struct {
	Products map[string]catalogProduct
}

type catalogProduct struct {
	ExtendedMetaInfo catalogMetadata
	Packages         []catalogPackage
	Distributions    map[string]string
}

type catalogMetadata struct {
	InstallAssistantPackageIdentifiers packageIdentifiers
}

type packageIdentifiers struct {
	SharedSupport string
}

type catalogPackage struct {
	URL, IntegrityDataURL string
	Size                  int64
}

type distribution struct {
	XMLName  xml.Name              `xml:"installer-gui-script"`
	Aux      distributionInfo      `xml:"auxinfo"`
	Tags     []string              `xml:"tags>tag"`
	Scripts  []string              `xml:"script"`
	Packages []distributionPackage `xml:"pkg-ref"`
}

type distributionInfo struct {
	Dict string `xml:",innerxml"`
}

type distributionPackage struct {
	ID      string `xml:"id,attr"`
	Version string `xml:"version,attr"`
	File    string `xml:",chardata"`
}

type candidate struct {
	installer
	distribution string
}

type readMetadata func(context.Context, string, string, int64) ([]byte, error)

var (
	// Existing checkpoints and offline installations retain the original package pin.
	legacyInstaller = installer{
		Version: "26.7.4",
		Build:   "25G429",
		URL:     packageURL,
		Size:    18391199226,
	}

	// Also support explicit offline selection of this release using the verified chunk map.
	bundledInstaller = installer{
		Version:   "26.7.5",
		Build:     "25G450",
		URL:       "https://swcdn.apple.com/content/downloads/56/25/142-76409-A_12GDBACTIY/h1z8je5npxmtjlll9qr3pnc4gsm5b6dnmf/InstallAssistant.pkg",
		Size:      18389700804,
		Integrity: "7701c30b9adff0cea04d3e893c967c1f1b2371fca86d5a4015353012eb180340",
	}

	tahoeVersion = regexp.MustCompile(`^26\.([6-9]|[1-9][0-9])(\.[1-9][0-9]{0,2})?$`)
	tahoeBuild   = regexp.MustCompile(`^25G[1-9][0-9]{1,3}$`)
	boardList    = regexp.MustCompile(`\bsupportedBoardIDs\s*=\s*\[([^\]]*)\]`)
	sha256Text   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (release installer) filename() string {
	return "InstallAssistant-" + release.Build + ".pkg"
}

func (release installer) valid() bool {
	if release == legacyInstaller || release == bundledInstaller {
		return true
	}

	if !tahoeVersion.MatchString(release.Version) || !tahoeBuild.MatchString(release.Build) {
		return false
	}

	if release.Build == legacyInstaller.Build || release.Build == bundledInstaller.Build {
		return false
	}

	return release.Size > 0 && release.Size <= 32*gib && sha256Text.MatchString(release.Integrity) && packageAddress(release.URL)
}

func (release installer) rank() int {
	_, version, _ := strings.Cut(release.Version, ".")
	minor, patch, _ := strings.Cut(version, ".")
	minorNumber, _ := strconv.Atoi(minor)
	patchNumber := 0

	if patch != "" {
		patchNumber, _ = strconv.Atoi(patch)
	}

	return minorNumber*1000 + patchNumber
}

// Match the release channel, embedded Mac Pro board and the exact kernel
// series used by the RTC, SYSENTER, MCE and Hyper-V entries in config.plist.
func (product *candidate) parse(dist []byte) error {
	var doc distribution

	err := xml.Unmarshal(dist, &doc)
	if err != nil {
		return err
	}

	var info map[string]string

	_, err = plist.Unmarshal([]byte(`<plist version="1.0">`+doc.Aux.Dict+`</plist>`), &info)
	if err != nil {
		return err
	}

	version := info["VERSION"]
	build := info["BUILD"]

	if !tahoeVersion.MatchString(version) || !tahoeBuild.MatchString(build) || !slices.Contains(doc.Tags, "CUSTOMER") {
		return nil
	}

	boards := boardList.FindStringSubmatch(strings.Join(doc.Scripts, "\n"))
	if boards == nil || !strings.Contains(boards[1], "'Mac-27AD2F918AE68F61'") {
		return nil
	}

	for _, pkg := range doc.Packages {
		if pkg.ID == "InstallAssistant" && pkg.File == "InstallAssistant.pkg" && pkg.Version == "25.6."+build[3:] {
			product.Version = version
			product.Build = build

			break
		}
	}

	return nil
}

func (releases catalog) candidates() []candidate {
	var products []candidate

	for _, product := range releases.Products {
		if product.ExtendedMetaInfo.InstallAssistantPackageIdentifiers.SharedSupport != "com.apple.pkg.InstallAssistant.macOSTahoe" {
			continue
		}

		dist := product.Distributions["English"]
		if dist == "" {
			dist = product.Distributions["en"]
		}

		if !strings.HasPrefix(dist, "https://swdist.apple.com/content/downloads/") {
			continue
		}

		for _, pkg := range product.Packages {
			if !packageAddress(pkg.URL) || pkg.IntegrityDataURL != pkg.URL+".integrityDataV1" || pkg.Size <= 0 || pkg.Size > 32*gib {
				continue
			}

			products = append(products, candidate{URL: pkg.URL, Size: pkg.Size, distribution: dist})
		}
	}

	return products
}

func discover(ctx context.Context, version string, get readMetadata) (installer, error) {
	data, err := get(ctx, tahoeCatalog, "", 32<<20)
	if err != nil {
		return installer{}, fmt.Errorf("fetch Apple Software Update catalog: %w", err)
	}

	var releases catalog

	_, err = plist.Unmarshal(data, &releases)
	if err != nil {
		return installer{}, err
	}

	products := releases.candidates()
	if len(products) == 0 || len(products) > 64 {
		return installer{}, fmt.Errorf("unexpected Tahoe product count %d", len(products))
	}

	// Distribution files are small. Limit concurrent requests even on a large catalog.
	var group sync.WaitGroup

	slots := make(chan struct{}, 4)
	failures := make([]error, len(products))

	for index := range products {
		slots <- struct{}{}

		group.Go(func() {
			defer func() {
				<-slots
			}()

			dist, err := get(ctx, products[index].distribution, "", 1<<20)
			if err == nil {
				err = products[index].parse(dist)
			}

			failures[index] = err
		})
	}

	group.Wait()

	var (
		best     installer
		bestRank int
	)

	for index := range products {
		product := &products[index]
		if product.Version == "" || version != "" && product.Version != version {
			continue
		}

		rank := product.rank()
		if best.Version == "" || rank > bestRank || rank == bestRank && newerBuild(product.Build, best.Build) {
			best = product.installer
			bestRank = rank
		}
	}

	err = errors.Join(failures...)
	if err != nil && (version == "" || best.Version == "") {
		return installer{}, fmt.Errorf("incomplete Tahoe catalog: %w", err)
	}

	if best.Version == "" {
		if version == "" {
			return installer{}, errors.New("no public Tahoe installers match the Mac Pro board and Darwin 25.6 firmware")
		}

		return installer{}, fmt.Errorf("no compatible public Tahoe installer for %q (requires a 25G build with the Mac Pro board)", version)
	}

	if best == legacyInstaller {
		return legacyInstaller, nil
	}

	raw, err := get(ctx, best.URL+".integrityDataV1", "", 1<<20)
	if err != nil {
		return installer{}, err
	}

	_, err = chunkMap(raw, best.Size, false)
	if err != nil {
		return installer{}, err
	}

	best.Integrity = host.Digest(raw)
	if !best.valid() {
		return installer{}, errors.New("unexpected installer identity or integrity data")
	}

	return best, nil
}

func newerBuild(build, current string) bool {
	return len(build) > len(current) || len(build) == len(current) && build > current
}

func packageAddress(raw string) bool {
	address, err := url.Parse(raw)
	if err != nil || address.Scheme != "https" || address.Host != "swcdn.apple.com" || address.User != nil {
		return false
	}

	if address.RawQuery != "" || address.Fragment != "" {
		return false
	}

	return strings.HasPrefix(address.Path, "/content/downloads/") && strings.HasSuffix(address.Path, "/InstallAssistant.pkg")
}

func metadata(ctx context.Context, address, cookie string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || !appleURL(req.URL) || cookie == "" && req.URL.Scheme != "https" {
		return nil, errors.New("invalid Apple metadata address")
	}

	if cookie != "" {
		req.Header.Set("Cookie", cookie)
		req.Header.Set("User-Agent", "InternetRecovery/1.0")
	}

	client := http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 4 || !appleURL(next.URL) || next.URL.Scheme != "https" {
				return errors.New("invalid Apple metadata redirect")
			}

			return nil
		},
	}

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}

	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("request for Apple metadata returned %s", res.Status)
	}

	var reader io.Reader = res.Body

	if address == tahoeCatalog && !res.Uncompressed {
		zipped, err := gzip.NewReader(io.LimitReader(reader, limit))
		if err != nil {
			return nil, err
		}

		defer zipped.Close()

		reader = zipped
	}

	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("oversized Apple metadata")
	}

	return data, err
}
