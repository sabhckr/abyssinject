package store

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

type Store struct {
	db *sql.DB
}

func (s *Store) Item(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	s.db.Query("SELECT * FROM items WHERE id = " + id)
	s.db.Query("SELECT * FROM items WHERE id = $1", id)
	s.db.QueryRowContext(r.Context(), fmt.Sprintf("SELECT * FROM items WHERE id = %s", id))
	n, _ := strconv.Atoi(r.FormValue("n"))
	u, _ := url.Parse(id)
	_, _ = n, u
}
