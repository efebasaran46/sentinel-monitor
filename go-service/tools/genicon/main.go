package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

type point struct {
	x float64
	y float64
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func cubic(p0, p1, p2, p3 point, t float64) point {
	u := 1 - t
	return point{
		x: u*u*u*p0.x + 3*u*u*t*p1.x + 3*u*t*t*p2.x + t*t*t*p3.x,
		y: u*u*u*p0.y + 3*u*u*t*p1.y + 3*u*t*t*p2.y + t*t*t*p3.y,
	}
}

func shieldPolygon() []point {
	top := point{0.5, 0.14}
	rightTop := point{0.80, 0.22}
	rightShoulder := point{0.80, 0.48}
	bottom := point{0.5, 0.89}
	leftShoulder := point{0.20, 0.48}
	leftTop := point{0.20, 0.22}

	var points []point
	const steps = 24
	for i := 0; i <= steps; i++ {
		points = append(points, cubic(top, point{0.62, 0.14}, point{0.75, 0.18}, rightTop, float64(i)/steps))
	}
	points = append(points, rightShoulder)
	for i := 1; i <= steps; i++ {
		points = append(points, cubic(rightShoulder, point{0.80, 0.68}, point{0.67, 0.81}, bottom, float64(i)/steps))
	}
	for i := 1; i <= steps; i++ {
		points = append(points, cubic(bottom, point{0.33, 0.81}, point{0.20, 0.68}, leftShoulder, float64(i)/steps))
	}
	points = append(points, leftTop)
	for i := 1; i <= steps; i++ {
		points = append(points, cubic(leftTop, point{0.25, 0.18}, point{0.38, 0.14}, top, float64(i)/steps))
	}
	return points
}

func pointInPolygon(poly []point, x, y float64) bool {
	inside := false
	j := len(poly) - 1
	for i := 0; i < len(poly); i++ {
		pi := poly[i]
		pj := poly[j]
		if (pi.y > y) != (pj.y > y) {
			intersection := (pj.x-pi.x)*(y-pi.y)/(pj.y-pi.y) + pi.x
			if x < intersection {
				inside = !inside
			}
		}
		j = i
	}
	return inside
}

func distanceToSegment(px, py float64, a, b point) float64 {
	dx := b.x - a.x
	dy := b.y - a.y
	lengthSquared := dx*dx + dy*dy
	t := 0.0
	if lengthSquared > 0 {
		t = ((px-a.x)*dx + (py-a.y)*dy) / lengthSquared
		t = clamp01(t)
	}
	nearestX := a.x + t*dx
	nearestY := a.y + t*dy
	return math.Hypot(px-nearestX, py-nearestY)
}

func heartbeatSegments() ([][2]point, float64) {
	points := []point{
		{0.28, 0.53},
		{0.39, 0.53},
		{0.45, 0.39},
		{0.52, 0.67},
		{0.58, 0.46},
		{0.62, 0.53},
		{0.72, 0.53},
	}
	segments := make([][2]point, 0, len(points)-1)
	for i := 0; i+1 < len(points); i++ {
		segments = append(segments, [2]point{points[i], points[i+1]})
	}
	return segments, 0.04
}

func roundedRectContains(px, py, margin, radius float64) bool {
	qx := math.Abs(px-0.5) - (0.5 - margin - radius)
	qy := math.Abs(py-0.5) - (0.5 - margin - radius)
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside+inside-radius <= 0
}

func renderIcon(size int) *image.NRGBA {
	poly := shieldPolygon()
	segments, stroke := heartbeatSegments()
	const supersample = 5
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var red, green, blue, alpha float64
			for sy := 0; sy < supersample; sy++ {
				for sx := 0; sx < supersample; sx++ {
					px := (float64(x) + (float64(sx)+0.5)/supersample) / float64(size)
					py := (float64(y) + (float64(sy)+0.5)/supersample) / float64(size)
					if !roundedRectContains(px, py, 0.035, 0.21) {
						continue
					}
					alpha++
					bgT := clamp01(py)
					r := lerp(0x0e, 0x07, bgT)
					g := lerp(0x1c, 0x12, bgT)
					b := lerp(0x2f, 0x1e, bgT)
					if pointInPolygon(poly, px, py) {
						shieldT := clamp01((py - 0.14) / (0.89 - 0.14))
						r = lerp(0x5e, 0x2d, shieldT)
						g = lerp(0xea, 0xd4, shieldT)
						b = lerp(0xd4, 0xbf, shieldT)
						strokeWidth := math.Max(stroke, 1.15/float64(size))
						for _, segment := range segments {
							if distanceToSegment(px, py, segment[0], segment[1]) <= strokeWidth {
								r = 0x0a
								g = 0x18
								b = 0x27
								break
							}
						}
					}
					red += r
					green += g
					blue += b
				}
			}
			samples := float64(supersample * supersample)
			if alpha > 0 {
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(math.Round(red / alpha)),
					G: uint8(math.Round(green / alpha)),
					B: uint8(math.Round(blue / alpha)),
					A: uint8(math.Round(alpha / samples * 255)),
				})
			}
		}
	}
	return img
}

func encodeDIB(img *image.NRGBA) []byte {
	size := img.Bounds().Dx()
	var buffer bytes.Buffer
	header := make([]byte, 40)
	binary.LittleEndian.PutUint32(header[0:4], 40)
	binary.LittleEndian.PutUint32(header[4:8], uint32(size))
	binary.LittleEndian.PutUint32(header[8:12], uint32(size*2))
	binary.LittleEndian.PutUint16(header[12:14], 1)
	binary.LittleEndian.PutUint16(header[14:16], 32)
	buffer.Write(header)

	for y := size - 1; y >= 0; y-- {
		for x := 0; x < size; x++ {
			c := img.NRGBAAt(x, y)
			buffer.WriteByte(c.B)
			buffer.WriteByte(c.G)
			buffer.WriteByte(c.R)
			buffer.WriteByte(c.A)
		}
	}

	rowBytes := ((size + 31) / 32) * 4
	andMask := make([]byte, rowBytes*size)
	for y := 0; y < size; y++ {
		sourceY := size - 1 - y
		for x := 0; x < size; x++ {
			if img.NRGBAAt(x, sourceY).A == 0 {
				andMask[y*rowBytes+x/8] |= 0x80 >> uint(x%8)
			}
		}
	}
	buffer.Write(andMask)
	return buffer.Bytes()
}

func encodePNG(img *image.NRGBA) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestCompression}
	if err := encoder.Encode(&buffer, img); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

type iconEntry struct {
	size int
	data []byte
}

func buildICO(sizes []int) ([]byte, error) {
	entries := make([]iconEntry, 0, len(sizes))
	for _, size := range sizes {
		img := renderIcon(size)
		var data []byte
		var err error
		if size >= 256 {
			data, err = encodePNG(img)
			if err != nil {
				return nil, err
			}
		} else {
			data = encodeDIB(img)
		}
		entries = append(entries, iconEntry{size: size, data: data})
	}

	var buffer bytes.Buffer
	header := make([]byte, 6)
	binary.LittleEndian.PutUint16(header[2:4], 1)
	binary.LittleEndian.PutUint16(header[4:6], uint16(len(entries)))
	buffer.Write(header)

	offset := 6 + 16*len(entries)
	for _, entry := range entries {
		directory := make([]byte, 16)
		if entry.size >= 256 {
			directory[0] = 0
			directory[1] = 0
		} else {
			directory[0] = byte(entry.size)
			directory[1] = byte(entry.size)
		}
		binary.LittleEndian.PutUint16(directory[4:6], 1)
		binary.LittleEndian.PutUint16(directory[6:8], 32)
		binary.LittleEndian.PutUint32(directory[8:12], uint32(len(entry.data)))
		binary.LittleEndian.PutUint32(directory[12:16], uint32(offset))
		buffer.Write(directory)
		offset += len(entry.data)
	}
	for _, entry := range entries {
		buffer.Write(entry.data)
	}
	return buffer.Bytes(), nil
}

func main() {
	output := flag.String("out", "assets/sentinel.ico", "output ICO path")
	flag.Parse()

	ico, err := buildICO([]int{16, 32, 48, 64, 256})
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate icon: %v\n", err)
		os.Exit(1)
	}
	if dir := filepath.Dir(*output); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "create output directory: %v\n", err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(*output, ico, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write icon: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote %s (%d bytes)\n", *output, len(ico))
}
