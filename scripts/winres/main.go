// winres writes the Windows resources of pmagent.exe: version information
// (publisher, product, description, version), an application manifest and
// the DSS Patcher icon, as rsrc_windows_<arch>.syso files that "go build"
// links into Windows builds of the package directory.
//
// An unsigned program without publisher or version information is one of the
// strongest signals antivirus machine-learning engines score as suspicious
// (RCA 2026-12-02: Trend Micro Apex One cleaned pmagent.exe). Run before a
// Windows build, remove the files afterwards (scripts/dist.sh and
// install-ubuntu.sh do both):
//
//	go run ./scripts/winres -version 0.10.6 -dir cmd/pmagent
//	go run ./scripts/winres -clean -dir cmd/pmagent
package main

import (
	"flag"
	"fmt"
	"image"
	"image/color"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

const (
	company   = "Dataspace Security"
	product   = "DSS Patcher"
	copyright = "Copyright © Dataspace Security. All rights reserved."
)

var archs = []winres.Arch{winres.ArchAMD64, winres.ArchI386, winres.ArchARM64}

func main() {
	dir := flag.String("dir", "cmd/pmagent", "package directory the .syso files go to")
	ver := flag.String("version", "", "file and product version (e.g. 0.10.6)")
	name := flag.String("name", "pmagent", "program name (without .exe)")
	desc := flag.String("description", "DSS Patcher Agent", "file description (shown by Windows and antivirus consoles)")
	clean := flag.Bool("clean", false, "remove the generated .syso files")
	flag.Parse()
	if err := run(*dir, *ver, *name, *desc, *clean); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

func sysoPath(dir string, a winres.Arch) string {
	return filepath.Join(dir, "rsrc_windows_"+string(a)+".syso")
}

var verRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}`)

func run(dir, ver, name, desc string, clean bool) error {
	if clean {
		for _, a := range archs {
			if err := os.Remove(sysoPath(dir, a)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	num := verRE.FindString(ver)
	if num == "" {
		return fmt.Errorf("-version %q: want a release number such as 0.10.6", ver)
	}
	rs, err := resources(num, ver, name, desc)
	if err != nil {
		return err
	}
	for _, a := range archs {
		f, err := os.Create(sysoPath(dir, a))
		if err != nil {
			return err
		}
		if err := rs.WriteObject(f, a); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	fmt.Printf("Windows resources for %s.exe %s (%s, %s) in %s\n", name, ver, company, desc, dir)
	return nil
}

func resources(num, ver, name, desc string) (*winres.ResourceSet, error) {
	rs := &winres.ResourceSet{}
	icon, err := winres.NewIconFromResizedImage(brandMark(256), nil)
	if err != nil {
		return nil, err
	}
	if err := rs.SetIcon(winres.Name("APPICON"), icon); err != nil {
		return nil, err
	}
	vi := version.Info{}
	vi.SetFileVersion(num)
	vi.SetProductVersion(num)
	for k, v := range map[string]string{
		version.CompanyName:      company,
		version.ProductName:      product,
		version.FileDescription:  desc,
		version.FileVersion:      ver,
		version.ProductVersion:   ver,
		version.InternalName:     name,
		version.OriginalFilename: name + ".exe",
		version.LegalCopyright:   copyright,
		version.Comments:         "Endpoint agent of DSS Patcher (offline patch management). It installs only updates approved on your organisation's DSS Patcher server and connects to nothing else.",
	} {
		if err := vi.Set(winres.LCIDDefault, k, v); err != nil {
			return nil, err
		}
	}
	rs.SetVersionInfo(vi)
	parts := strings.Split(num, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	rs.SetManifest(winres.AppManifest{
		Identity:      winres.AssemblyIdentity{Name: "DataspaceSecurity.DSSPatcher." + name, Version: [4]uint16{atou(parts[0]), atou(parts[1]), atou(parts[2]), atou(parts[3])}},
		Description:   desc,
		Compatibility: winres.Win10AndAbove,
		// The service runs as SYSTEM; the setup asks for administrator rights
		// itself (ShellExecute "runas") only when it needs them.
		ExecutionLevel: winres.AsInvoker,
		// The setup window is laid out in pixels: Windows scales it.
		DPIAwareness:        winres.DPIUnaware,
		UseCommonControlsV6: true, // themed buttons and fields in the setup window
		LongPathAware:       true,
	})
	return rs, nil
}

func atou(s string) uint16 {
	var n uint16
	fmt.Sscanf(s, "%d", &n)
	return n
}

// brandMark draws the DSS Patcher mark (web/public/favicon.svg): a rounded
// navy tile with two white arcs and a teal bar, 4×4 supersampled.
func brandMark(size int) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	navy := [3]float64{0x0e, 0x1a, 0x2e}
	white := [3]float64{0xff, 0xff, 0xff}
	teal := [3]float64{0x4f, 0xc1, 0xae}
	const ss = 4
	scale := 64.0 / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) * scale
					y := (float64(py) + (float64(sy)+0.5)/ss) * scale
					if !inRoundRect(x, y, 64, 64, 14) {
						continue
					}
					c := navy
					// SVG: translate(12.05 7) scale(.07716), stroke width 89.
					ux, uy := (x-12.05)/0.07716, (y-7)/0.07716
					if onArcPath(ux, uy, 44, 604, 280) || onArcPath(ux, uy, 184, 464, 140) {
						c = white
					}
					if segDist(ux, uy, 44.5, 324, 186.5, 324) <= 44.5 {
						c = teal
					}
					r, g, b, a = r+c[0], g+c[1], b+c[2], a+1
				}
			}
			if a == 0 {
				continue
			}
			img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(255 * a / (ss * ss))})
		}
	}
	return img
}

func inRoundRect(x, y, w, h, rad float64) bool {
	if x < 0 || y < 0 || x > w || y > h {
		return false
	}
	cx := math.Max(rad, math.Min(w-rad, x))
	cy := math.Max(rad, math.Min(h-rad, y))
	return math.Hypot(x-cx, y-cy) <= rad
}

// onArcPath: within the stroke of "M44.5 top H193 a R R 0 0 1 0 2R H44.5"
// (a horizontal line, a right half-circle centred at (193, 324), a line back).
func onArcPath(x, y, top, bottom, rad float64) bool {
	const half = 44.5
	if segDist(x, y, 44.5, top, 193, top) <= half || segDist(x, y, 193, bottom, 44.5, bottom) <= half {
		return true
	}
	return x >= 193 && math.Abs(math.Hypot(x-193, y-324)-rad) <= half
}

func segDist(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := ((px-ax)*dx + (py-ay)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}
