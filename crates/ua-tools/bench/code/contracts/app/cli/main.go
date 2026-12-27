package main

import (
	"fmt"
	"net/http"
	"net/url"
)

func show(base, id string) (*http.Response, error) {
	return http.Get(base + "/api/bills/" + id)
}

func create(base string) (*http.Request, error) {
	return http.NewRequest("POST", base+"/api/bills", nil)
}

func export(base, month string) (*http.Response, error) {
	return http.Get(fmt.Sprintf("%s/api/bills/export/%s", base, month))
}

func joined(base, id string) (*http.Response, error) {
	u, _ := url.JoinPath(base, "api", "bills", id)
	return http.Get(u)
}
