package main

// Sample intentionally vulnerable Go fixture for AiSG Stage 11 tests.
import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handleUser(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))

	data, _ := os.ReadFile(r.URL.Query().Get("file"))
	_, _ = w.Write(data)

	_, _ = http.Get(r.URL.Query().Get("callback"))
	_ = exec.Command("sh", "-c", name).Run()
}
