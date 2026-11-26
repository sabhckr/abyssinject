package shop

import (
	"database/sql"
	"net/http"
	"strconv"
)

type Handler struct {
	db *sql.DB
}

func (h *Handler) lookup(name string) {
	h.db.Query("SELECT * FROM items WHERE name = '" + name + "'")
}

func (h *Handler) byID(raw string) {
	id, err := strconv.Atoi(raw)
	if err != nil {
		return
	}
	h.db.Query("SELECT * FROM items WHERE id = " + strconv.Itoa(id))
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	h.lookup(name)
	h.byID(r.URL.Query().Get("id"))
	h.db.Query("SELECT * FROM items WHERE name = $1", name)
}
