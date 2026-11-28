package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testApp

func testApp() *App {
	return &App{
		Sessions:        NewSessions(),
		RefreshSessions: NewRefreshSessions(),
		Limiter:         NewRateLimiter(5 * time.Second),
	}
}

// TestMeWithoutToken — check GET /me without token returns 401.
func TestMeWithoutToken(t *testing.T) {
	app := testApp()

	// create test HTTP request
	req := httptest.NewRequest("GET", "/me", nil)
	// create ResponseRecorder — he is wrote response
	rec := httptest.NewRecorder()

	// calling middleware + handler.
	handler := app.authMiddleware(http.HandlerFunc(app.meHandler))
	handler.ServeHTTP(rec, req)

	// check status
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}

	// check body
	if !strings.Contains(rec.Body.String(), "unauthorized") {
		t.Errorf("expected 'unauthorized' in body, got %s", rec.Body.String())
	}
}

// TestLoginInvalidJSON — check POST /login wotn wrong JSON and return 400
func TestLoginInvalidJSON(t *testing.T) {
	app := testApp()

	req := httptest.NewRequest("POST", "/login", strings.NewReader("not a json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.loginHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

// TestRegisterShortPassword — check POST /register with short pass and return 400
func TestRegisterShortPassword(t *testing.T) {
	app := testApp()

	body := `{"email":"test@example.invalid","password":"short"}`
	req := httptest.NewRequest("POST", "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.registerHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

// testAppWithDB create APP with real DB
// Needed real envoronment files POSTGRES_DB, POSTGRES_USER, POSTGRES_PASSWORD.
func testAppWithDB(t *testing.T) *App {
	t.Helper()

	db, err := openDB()
	if err != nil {
		t.Fatalf("could not open DB: %v", err)
	}

	return &App{
		DB:              db,
		Sessions:        NewSessions(),
		RefreshSessions: NewRefreshSessions(),
		Limiter:         NewRateLimiter(5 * time.Second),
	}
}

// TestGetResumeNotFound —checked GET /resumes/999 returned 404.
func TestGetResumeNotFound(t *testing.T) {
	app := testAppWithDB(t)
	defer app.DB.Close()

	// create session for test user (id=1).
	token, err := app.Sessions.Create("1", time.Hour)
	if err != nil {
		t.Fatalf("could not create session: %v", err)
	}

	req := httptest.NewRequest("GET", "/resumes/999", nil)
	req.SetPathValue("id", "999")
	req.AddCookie(&http.Cookie{Name: "edu_session", Value: token})
	rec := httptest.NewRecorder()

	app.authMiddleware(http.HandlerFunc(app.getResumeHandler)).ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestGetResumeForbidden — checks other resume returns 403.
func TestGetResumeForbidden(t *testing.T) {
	app := testAppWithDB(t)
	defer app.DB.Close()

	// create session for user id=2 (learner-b).
	token, err := app.Sessions.Create("2", time.Hour)
	if err != nil {
		t.Fatalf("could not create session: %v", err)
	}

	// resume id=1  learner -a (id=1),  call learner-b (id=2).
	req := httptest.NewRequest("GET", "/resumes/1", nil)
	req.SetPathValue("id", "1")
	req.AddCookie(&http.Cookie{Name: "edu_session", Value: token})
	rec := httptest.NewRecorder()

	app.authMiddleware(http.HandlerFunc(app.getResumeHandler)).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestUploadEmptyFile — checks whar empty file returns 422.
func TestUploadEmptyFile(t *testing.T) {
	app := testAppWithDB(t)
	defer app.DB.Close()

	// create session
	token, err := app.Sessions.Create("1", time.Hour)
	if err != nil {
		t.Fatalf("could not create session: %v", err)
	}

	// create multipart-form with empty file
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	part, err := writer.CreateFormFile("resume", "empty.txt")
	if err != nil {
		t.Fatalf("could not create form file: %v", err)
	}
	part.Write([]byte(""))
	writer.Close()

	req := httptest.NewRequest("POST", "/resumes", &buf)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "edu_session", Value: token})
	rec := httptest.NewRecorder()

	app.authMiddleware(http.HandlerFunc(app.resumeUploadHandler)).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("expected 422, got %d: %s", rec.Code, rec.Body.String())
	}
}
