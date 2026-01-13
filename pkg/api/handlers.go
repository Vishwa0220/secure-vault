package api

import (
	"net/http"
	"strconv"

	"secure-vault/pkg/vault"

	"github.com/gin-gonic/gin"
)

type API struct {
	vault *vault.VaultService
}

func NewAPI(vault *vault.VaultService) *API {
	return &API{vault: vault}
}

// Request/Response types

type InitRequest struct {
	Passphrase string `json:"passphrase" binding:"required"`
}

type UnlockRequest struct {
	Passphrase string `json:"passphrase" binding:"required"`
}

type PutSecretRequest struct {
	SecretID  string            `json:"secret_id" binding:"required"`
	Value     string            `json:"value" binding:"required"`
	Metadata  map[string]string `json:"metadata"`
}

type GetSecretRequest struct {
	SecretID string `json:"secret_id" binding:"required"`
	Version  int    `json:"version"`
}

type RotateSecretRequest struct {
	SecretID         string `json:"secret_id" binding:"required"`
	NewValue         string `json:"new_value" binding:"required"`
	GracePeriodHours int    `json:"grace_period_hours"`
}

type SecretResponse struct {
	SecretID string `json:"secret_id"`
	Value    string `json:"value"`
	Version  int    `json:"version"`
}

type StatusResponse struct {
	Initialized bool `json:"initialized"`
	Unlocked    bool `json:"unlocked"`
}

type AuditVerifyResponse struct {
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors,omitempty"`
}

// Handlers

func (a *API) Initialize(c *gin.Context) {
	var req InitRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	err := a.vault.Initialize(c.Request.Context(), req.Passphrase)
	if err != nil {
		if err == vault.ErrVaultAlreadyInit {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "vault initialized successfully"})
}

func (a *API) Unlock(c *gin.Context) {
	var req UnlockRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	err := a.vault.Unlock(c.Request.Context(), req.Passphrase)
	if err != nil {
		if err == vault.ErrVaultNotInitialized {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		} else if err == vault.ErrInvalidPassphrase {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "vault unlocked successfully"})
}

func (a *API) Lock(c *gin.Context) {
	a.vault.Lock()
	c.JSON(http.StatusOK, gin.H{"message": "vault locked successfully"})
}

func (a *API) PutSecret(c *gin.Context) {
	var req PutSecretRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	err := a.vault.PutSecret(c.Request.Context(), req.SecretID, []byte(req.Value), req.Metadata)
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "secret stored successfully"})
}

func (a *API) GetSecret(c *gin.Context) {
	secretID := c.Query("secret_id")
	if secretID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "secret_id is required"})
		return
	}

	version := 0
	if v := c.Query("version"); v != "" {
		var err error
		version, err = strconv.Atoi(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid version"})
			return
		}
	}

	plaintext, actualVersion, err := a.vault.GetSecret(c.Request.Context(), secretID, version)
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else if err == vault.ErrSecretNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	// Return secret in memory only (no logging of plaintext)
	c.JSON(http.StatusOK, SecretResponse{
		SecretID: secretID,
		Value:    string(plaintext),
		Version:  actualVersion,
	})
}

func (a *API) RotateSecret(c *gin.Context) {
	var req RotateSecretRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	err := a.vault.RotateSecret(c.Request.Context(), req.SecretID, []byte(req.NewValue), req.GracePeriodHours)
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else if err == vault.ErrSecretNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "secret rotated successfully"})
}

func (a *API) Backup(c *gin.Context) {
	backup, err := a.vault.Backup(c.Request.Context())
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	// Return backup as JSON
	c.JSON(http.StatusOK, backup)
}

func (a *API) VerifyAudit(c *gin.Context) {
	valid, errors, err := a.vault.VerifyAuditLog(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, AuditVerifyResponse{
		Valid:  valid,
		Errors: errors,
	})
}

func (a *API) Status(c *gin.Context) {
	// Check if vault is initialized
	metadata, err := a.vault.GetVaultMetadata(c.Request.Context())
	initialized := err == nil && metadata.Initialized
	unlocked := a.vault.IsUnlocked()

	c.JSON(http.StatusOK, StatusResponse{
		Initialized: initialized,
		Unlocked:    unlocked,
	})
}

// SetupRouter creates and configures the Gin router
func (a *API) SetupRouter() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// Serve static files (web UI)
	r.Static("/web", "./web")

	// Redirect root to web UI
	r.GET("/", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, "/web/")
	})

	// Health check
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "healthy"})
	})

	// Vault operations
	api := r.Group("/api/v1")
	{
		api.POST("/init", a.Initialize)
		api.POST("/unlock", a.Unlock)
		api.POST("/lock", a.Lock)
		api.GET("/status", a.Status)

		api.POST("/secrets", a.PutSecret)
		api.GET("/secrets", a.GetSecret)
		api.POST("/secrets/rotate", a.RotateSecret)

		api.GET("/backup", a.Backup)
		api.GET("/audit/verify", a.VerifyAudit)
	}

	return r
}
