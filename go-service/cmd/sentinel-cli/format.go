package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func sanitizeText(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	for _, r := range value {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			builder.WriteRune(' ')
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			builder.WriteRune(' ')
		default:
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func runeLen(value string) int {
	return utf8.RuneCountInString(value)
}

func truncateRunes(value string, width int) string {
	if width <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 3 {
		return string(runes[:width])
	}
	return string(runes[:width-2]) + ".."
}

func truncateText(value string, width int) string {
	return truncateRunes(sanitizeText(value), width)
}

func padRight(value string, width int) string {
	value = truncateRunes(value, width)
	if missing := width - runeLen(value); missing > 0 {
		return value + strings.Repeat(" ", missing)
	}
	return value
}

func padLeft(value string, width int) string {
	value = truncateRunes(value, width)
	if missing := width - runeLen(value); missing > 0 {
		return strings.Repeat(" ", missing) + value
	}
	return value
}

func formatAny(value any) string {
	switch typed := value.(type) {
	case nil:
		return "-"
	case string:
		return typed
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case float64:
		return formatDecimal(typed)
	case float32:
		return formatDecimal(float64(typed))
	case int:
		return strconv.Itoa(typed)
	case int8:
		return strconv.FormatInt(int64(typed), 10)
	case int16:
		return strconv.FormatInt(int64(typed), 10)
	case int32:
		return strconv.FormatInt(int64(typed), 10)
	case int64:
		return strconv.FormatInt(typed, 10)
	case uint:
		return strconv.FormatUint(uint64(typed), 10)
	case uint8:
		return strconv.FormatUint(uint64(typed), 10)
	case uint16:
		return strconv.FormatUint(uint64(typed), 10)
	case uint32:
		return strconv.FormatUint(uint64(typed), 10)
	case uint64:
		return strconv.FormatUint(typed, 10)
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return fmt.Sprint(typed)
		}
		return string(encoded)
	}
}

func formatDecimal(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "-"
	}
	absolute := math.Abs(value)
	if absolute >= 1e9 || (absolute > 0 && absolute < 0.0001) {
		return strconv.FormatFloat(value, 'g', 6, 64)
	}
	rounded := math.Round(value*100) / 100
	return strconv.FormatFloat(rounded, 'f', -1, 64)
}

func formatBytesAmount(bytes float64) string {
	if math.IsNaN(bytes) || math.IsInf(bytes, 0) || bytes < 0 {
		bytes = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	unit := 0
	for bytes >= 1024 && unit < len(units)-1 {
		bytes /= 1024
		unit++
	}
	digits := 1
	if unit == 0 {
		digits = 0
	}
	return fmt.Sprintf("%.*f %s", digits, bytes, units[unit])
}

func formatRate(bytes float64) string {
	if math.IsNaN(bytes) || math.IsInf(bytes, 0) || bytes < 0 {
		bytes = 0
	}
	units := []string{"B", "K", "M", "G", "T"}
	unit := 0
	for bytes >= 1024 && unit < len(units)-1 {
		bytes /= 1024
		unit++
	}
	if unit == 0 || bytes >= 10 {
		return fmt.Sprintf("%.0f%s/s", bytes, units[unit])
	}
	return fmt.Sprintf("%.1f%s/s", bytes, units[unit])
}

func formatRateVerbose(bytes float64) string {
	return formatBytesAmount(bytes) + "/s"
}

func formatPercent(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "0.0%"
	}
	return fmt.Sprintf("%.1f%%", value)
}

func formatTimeOfDay(value time.Time) string {
	if value.IsZero() {
		return "--:--:--"
	}
	return value.Local().Format("15:04:05")
}

func formatDateTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return value.Local().Format("2006-01-02 15:04:05")
}

func formatAge(now, value time.Time) string {
	if value.IsZero() {
		return "never"
	}
	age := now.Sub(value)
	if age < 0 {
		age = 0
	}
	if age < time.Second {
		return "now"
	}
	if age < time.Minute {
		return fmt.Sprintf("%ds ago", int(age.Seconds()))
	}
	if age < time.Hour {
		return fmt.Sprintf("%dm ago", int(age.Minutes()))
	}
	return fmt.Sprintf("%dh ago", int(age.Hours()))
}

func normalizeSeverity(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "critical", "high", "warning", "info", "low":
		return value
	case "error":
		return "high"
	case "warn":
		return "warning"
	default:
		return "info"
	}
}

func severityLabel(value string) string {
	return strings.ToUpper(normalizeSeverity(value))
}

func wrapText(value string, width, maxLines int) []string {
	if width <= 0 || maxLines <= 0 {
		return nil
	}
	words := strings.Fields(sanitizeText(value))
	if len(words) == 0 {
		return nil
	}
	lines := make([]string, 0, maxLines)
	current := ""
	for _, word := range words {
		if runeLen(word) > width {
			word = truncateRunes(word, width)
		}
		candidate := word
		if current != "" {
			candidate = current + " " + word
		}
		if runeLen(candidate) <= width {
			current = candidate
			continue
		}
		if current == "" {
			current = word
			continue
		}
		if len(lines) == maxLines-1 {
			lines = append(lines, truncateRunes(current+" ..", width))
			return lines
		}
		lines = append(lines, current)
		current = word
	}
	if current != "" && len(lines) < maxLines {
		lines = append(lines, current)
	}
	return lines
}
