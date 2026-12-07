package httpapi

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed web
var dashboardFiles embed.FS

func embeddedDashboard() (http.Handler, error) {
	files, err := fs.Sub(dashboardFiles, "web")
	if err != nil {
		return nil, err
	}
	return http.FileServer(http.FS(files)), nil
}
