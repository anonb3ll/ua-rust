package bills

import (
	"net/http"
	"os"
)

func Serve() error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/bills", create)
	mux.HandleFunc("GET /api/bills/{id}", show)
	mux.HandleFunc("/api/bills/export/", export)
	return http.ListenAndServe(":"+os.Getenv("SHOP_PORT"), mux)
}
