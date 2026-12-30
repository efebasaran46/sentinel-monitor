package contract

import (
	"encoding/json"
	"time"
)

const (
	PluginStatusOnline  = "online"
	PluginStatusOffline = "offline"
)

type LocalizedText struct {
	En string `json:"en"`
	Tr string `json:"tr"`
}

func (l *LocalizedText) UnmarshalJSON(data []byte) error {
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		*l = LocalizedText{En: plain, Tr: plain}
		return nil
	}
	type plainText LocalizedText
	var value plainText
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if value.En == "" {
		value.En = value.Tr
	}
	if value.Tr == "" {
		value.Tr = value.En
	}
	*l = LocalizedText(value)
	return nil
}

type PluginRegisterRequest struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	ControlURL string   `json:"control_url"`
	UI         PluginUI `json:"ui"`
}

type PluginUI struct {
	TabTitle LocalizedText  `json:"tab_title"`
	Icon     string         `json:"icon,omitempty"`
	Cards    []PluginCard   `json:"cards,omitempty"`
	Table    *PluginTable   `json:"table,omitempty"`
	Actions  []PluginAction `json:"actions,omitempty"`
}

type PluginCard struct {
	ID    string        `json:"id"`
	Label LocalizedText `json:"label"`
	Unit  string        `json:"unit,omitempty"`
	Icon  string        `json:"icon,omitempty"`
}

type PluginTable struct {
	Title      *LocalizedText      `json:"title,omitempty"`
	Searchable bool                `json:"searchable,omitempty"`
	Columns    []PluginTableColumn `json:"columns"`
	Filters    []string            `json:"filters,omitempty"`
}

type PluginTableColumn struct {
	Key   string        `json:"key"`
	Label LocalizedText `json:"label"`
}

type PluginAction struct {
	ID      string         `json:"id"`
	Label   LocalizedText  `json:"label"`
	Icon    string         `json:"icon,omitempty"`
	Style   string         `json:"style,omitempty"`
	Confirm *LocalizedText `json:"confirm,omitempty"`
}

type PluginDataPayload struct {
	PluginID  string           `json:"plugin_id"`
	Timestamp string           `json:"timestamp"`
	Cards     map[string]any   `json:"cards,omitempty"`
	Rows      []map[string]any `json:"rows,omitempty"`
}

type PluginAlertPayload struct {
	PluginID    string            `json:"plugin_id"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Target      string            `json:"target,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type PluginHeartbeatPayload struct {
	PluginID string `json:"plugin_id"`
}

type PluginActionRequest struct {
	PluginID string `json:"plugin_id"`
	ActionID string `json:"action_id"`
}

type PluginState struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Version   string           `json:"version"`
	Status    string           `json:"status"`
	LastSeen  time.Time        `json:"last_seen"`
	Timestamp string           `json:"timestamp,omitempty"`
	Cards     map[string]any   `json:"cards"`
	Rows      []map[string]any `json:"rows"`
	UI        PluginUI         `json:"ui"`
}
