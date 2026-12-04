package main

import (
	"log"
	"net/http"
	"os"

	filemanager "github.com/LiveUX/file-manager-go"
)

func main() {
	root := os.Getenv("LIVEUX_FM_STORAGE_ROOT")
	if root == "" {
		root = "./storage/uploads"
	}
	csrf := os.Getenv("LIVEUX_FM_TEST_CSRF")

	h, err := filemanager.NewHandler(filemanager.Config{
		Volumes: []filemanager.VolumeConfig{
			{Name: "uploads", Label: "Go Storage", Root: root},
		},
		BaseURL:      "/_liveux-file-manager",
		CSRFToken:    csrf,
		CSRFRequired: csrf != "",
		TrashEnabled: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	addr := os.Getenv("LIVEUX_FM_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8096"
	}
	log.Printf("LiveUX FileManager Go server listening on http://%s", addr)
	log.Fatal(http.ListenAndServe(addr, h))
}
