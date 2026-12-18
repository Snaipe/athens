// Copyright Franklin "Snaipe" Mathieu.
//
// Use of this source code is governed by the MIT license that can be
// found in the LICENSE file.

// Package github is an Athens connector that authenticates users with
// GitHub OAuth. It uses only basic types in its API and does not import
// Athens.
package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"golang.org/x/oauth2"
	oauth2github "golang.org/x/oauth2/github"
)

// Config configures a Connector with a GitHub OAuth app's credentials.
type Config struct {
	ClientID     string
	ClientSecret string
}

// Connector authenticates users against GitHub.
type Connector struct {
	oauth2 oauth2.Config
}

// New returns a Connector for cfg.
func New(cfg Config) *Connector {
	return &Connector{
		oauth2: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     oauth2github.Endpoint,
			Scopes:       []string{"read:user", "user:email"},
		},
	}
}

// AuthURL returns the GitHub authorization URL.
func (c *Connector) AuthURL(callbackURL string, state string) (string, error) {
	cfg := c.oauth2
	cfg.RedirectURL = callbackURL
	return cfg.AuthCodeURL(state), nil
}

// Exchange trades the code for the user's profile. The subject is the
// numeric GitHub user ID. We only set email_verified if GitHub reports
// the address as verified.
func (c *Connector) Exchange(ctx context.Context, callbackURL string, code string) (string, map[string]any, error) {
	cfg := c.oauth2
	cfg.RedirectURL = callbackURL

	token, err := cfg.Exchange(ctx, code)
	if err != nil {
		return "", nil, fmt.Errorf("token exchange: %w", err)
	}

	client := oauth2.NewClient(ctx, oauth2.StaticTokenSource(token))

	user, err := fetchUser(ctx, client)
	if err != nil {
		return "", nil, err
	}

	subject := strconv.FormatInt(user.ID, 10)
	claims := map[string]any{
		"name":               user.Name,
		"preferred_username": user.Login,
		"picture":            user.AvatarURL,
		"profile":            user.HTMLURL,
	}

	// The profile email is whatever the user chose to show publicly. Only
	// the emails endpoint tells us whether an address was verified.
	emails, err := fetchEmails(ctx, client)
	if err != nil {
		return "", nil, err
	}
	if email, verified, ok := pickEmail(user.Email, emails); ok {
		claims["email"] = email
		claims["email_verified"] = verified
	}

	return subject, claims, nil
}

// pickEmail picks the public profile email if there is one, and the
// primary verified address otherwise. It also reports whether the address
// it picked is verified.
func pickEmail(profileEmail string, emails []githubEmail) (string, bool, bool) {
	if profileEmail != "" {
		for _, e := range emails {
			if e.Email == profileEmail {
				return e.Email, e.Verified, true
			}
		}
		return profileEmail, false, true
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email, true, true
		}
	}
	return "", false, false
}

type githubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	AvatarURL string `json:"avatar_url"`
	HTMLURL   string `json:"html_url"`
}

func fetchUser(ctx context.Context, client *http.Client) (*githubUser, error) {
	resp, err := get(ctx, client, "https://api.github.com/user")
	if err != nil {
		return nil, fmt.Errorf("github user api: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github user api: status %d", resp.StatusCode)
	}

	var user githubUser
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("github user api: %w", err)
	}
	return &user, nil
}

type githubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func fetchEmails(ctx context.Context, client *http.Client) ([]githubEmail, error) {
	resp, err := get(ctx, client, "https://api.github.com/user/emails")
	if err != nil {
		return nil, fmt.Errorf("github emails api: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github emails api: status %d", resp.StatusCode)
	}

	var emails []githubEmail
	if err := json.NewDecoder(resp.Body).Decode(&emails); err != nil {
		return nil, fmt.Errorf("github emails api: %w", err)
	}
	return emails, nil
}

func get(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	return client.Do(req)
}
