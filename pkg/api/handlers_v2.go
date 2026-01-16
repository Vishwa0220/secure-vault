package api

import (
	"net/http"
	"strconv"

	"secure-vault/pkg/keystore"
	"secure-vault/pkg/vault"

	"github.com/gin-gonic/gin"
)

type APIV2 struct {
	vault *vault.VaultServiceV2
}

func NewAPIV2(vault *vault.VaultServiceV2) *APIV2 {
	return &APIV2{vault: vault}
}

// Request/Response types

type InitRequestV2 struct {
	// No passphrase needed for V2
}

type ExportPassphraseRequest struct {
	Passphrase string `json:"passphrase" binding:"required,min=16"`
}

type ImportPassphraseRequest struct {
	Passphrase string `json:"passphrase" binding:"required"`
	ExportData string `json:"export_data" binding:"required"`
}

type ExportAllSecretsRequest struct {
	Passphrase string `json:"passphrase" binding:"required,min=16"`
}

type StatusResponseV2 struct {
	Initialized      bool   `json:"initialized"`
	Unlocked         bool   `json:"unlocked"`
	KeystoreType     string `json:"keystore_type"`
	SecurityLevel    string `json:"security_level"`
	RotationInfo     RotationStatusResponse `json:"rotation_info,omitempty"`
}

type RotationStatusResponse struct {
	CurrentIteration uint64 `json:"current_iteration"`
	LastRotation     string `json:"last_rotation"`
	NextRotation     string `json:"next_rotation"`
	RotationInterval string `json:"rotation_interval"`
}

// Handlers

func (a *APIV2) Initialize(c *gin.Context) {
	err := a.vault.Initialize(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":       "vault initialized successfully",
		"keystore_type": "distributed (5 fragments)",
		"auto_rotation": "enabled",
	})
}

func (a *APIV2) Unlock(c *gin.Context) {
	err := a.vault.Unlock(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "vault unlocked successfully"})
}

func (a *APIV2) Lock(c *gin.Context) {
	a.vault.Lock()
	c.JSON(http.StatusOK, gin.H{"message": "vault locked successfully"})
}

func (a *APIV2) PutSecret(c *gin.Context) {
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

func (a *APIV2) GetSecret(c *gin.Context) {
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

	c.JSON(http.StatusOK, SecretResponse{
		SecretID: secretID,
		Value:    string(plaintext),
		Version:  actualVersion,
	})
}

// ExportPassphrase exports the master key encrypted with a passphrase
// This creates a backup file that can be used for disaster recovery
func (a *APIV2) ExportPassphrase(c *gin.Context) {
	var req ExportPassphraseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	export, err := a.vault.ExportWithPassphrase(c.Request.Context(), req.Passphrase)
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	// Convert to JSON
	jsonData, err := export.ExportToJSON()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to serialize export"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":     "master key exported successfully",
		"export_data": jsonData,
		"instructions": "Save this export data securely. You can use it to restore the vault with the passphrase.",
	})
}

// ImportPassphrase imports master key from passphrase-protected export
// This restores the vault from a backup
func (a *APIV2) ImportPassphrase(c *gin.Context) {
	var req ImportPassphraseRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Parse export data
	export, err := keystore.ImportFromJSON(req.ExportData)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid export data"})
		return
	}

	// Import
	err = a.vault.ImportFromPassphrase(c.Request.Context(), export, req.Passphrase)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "vault restored successfully from backup",
	})
}

// ExportAllSecrets exports all secrets decrypted (protected by passphrase)
// This allows bulk download of all credentials
func (a *APIV2) ExportAllSecrets(c *gin.Context) {
	var req ExportAllSecretsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	export, err := a.vault.ExportAllSecrets(c.Request.Context(), req.Passphrase)
	if err != nil {
		if err == vault.ErrVaultNotUnlocked {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}

	// Convert to JSON
	jsonData, err := export.ToJSON()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to serialize export"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":      "secrets exported successfully",
		"secret_count": export.SecretCount,
		"export_data":  jsonData,
		"instructions": "This export contains all your secrets encrypted with the passphrase. Keep it secure!",
	})
}

// DecryptSecretsExport decrypts an exported secrets file with passphrase
// This allows importing the bulk export
func (a *APIV2) DecryptSecretsExport(c *gin.Context) {
	var req struct {
		Passphrase string `json:"passphrase" binding:"required"`
		ExportData string `json:"export_data" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Parse export
	export, err := vault.SecretExportFromJSON(req.ExportData)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid export data"})
		return
	}

	// Decrypt
	err = export.DecryptWithPassphrase(req.Passphrase)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":      "secrets decrypted successfully",
		"secret_count": export.SecretCount,
		"secrets":      export.Secrets,
	})
}

func (a *APIV2) Status(c *gin.Context) {
	unlocked := a.vault.IsUnlocked()

	response := StatusResponseV2{
		Initialized:   true, // V2 is initialized if it's running
		Unlocked:      unlocked,
		KeystoreType:  "distributed (5 fragments)",
		SecurityLevel: "⭐⭐⭐⭐ (4/5) - Software Multi-Layer Defense",
	}

	if unlocked {
		rotationInfo := a.vault.GetRotationInfo()
		response.RotationInfo = RotationStatusResponse{
			CurrentIteration: rotationInfo.CurrentIteration,
			LastRotation:     rotationInfo.LastRotation.Format("2006-01-02 15:04:05"),
			NextRotation:     rotationInfo.NextRotation.Format("2006-01-02 15:04:05"),
			RotationInterval: rotationInfo.RotationInterval.String(),
		}
	}

	c.JSON(http.StatusOK, response)
}

// SetupRouter creates and configures the Gin router for V2
func (a *APIV2) SetupRouter() *gin.Engine {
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
		c.JSON(http.StatusOK, gin.H{"status": "healthy", "version": "v2"})
	})

	// Vault operations
	api := r.Group("/api/v2")
	{
		api.POST("/init", a.Initialize)
		api.POST("/unlock", a.Unlock)
		api.POST("/lock", a.Lock)
		api.GET("/status", a.Status)

		api.POST("/secrets", a.PutSecret)
		api.GET("/secrets", a.GetSecret)

		// Export/Import endpoints
		api.POST("/export/passphrase", a.ExportPassphrase)
		api.POST("/import/passphrase", a.ImportPassphrase)
		api.POST("/export/secrets", a.ExportAllSecrets)
		api.POST("/decrypt/secrets", a.DecryptSecretsExport)
	}

	return r
}
