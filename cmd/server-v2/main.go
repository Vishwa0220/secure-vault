package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"secure-vault/pkg/api"
	"secure-vault/pkg/vault"
)

const (
	DefaultMongoURI      = "mongodb://localhost:27017"
	DefaultDBName        = "secure_vault_v2"
	DefaultPort          = "8200"
	DefaultRotationHours = 24
)

func main() {
	// Get configuration from environment or use defaults
	mongoURI := getEnv("MONGO_URI", DefaultMongoURI)
	dbName := getEnv("DB_NAME", DefaultDBName)
	port := getEnv("PORT", DefaultPort)
	rotationHours := getEnvInt("ROTATION_HOURS", DefaultRotationHours)

	log.Println("Starting Secure Vault V2...")
	log.Printf("MongoDB URI: %s", mongoURI)
	log.Printf("Database: %s", dbName)
	log.Printf("Rotation Interval: %d hours", rotationHours)

	// Create vault service
	vaultService, err := vault.NewVaultServiceV2(
		mongoURI,
		dbName,
		time.Duration(rotationHours)*time.Hour,
	)
	if err != nil {
		log.Fatalf("Failed to create vault service: %v", err)
	}

	// Try to unlock (will fail if not initialized)
	ctx := context.Background()
	err = vaultService.Unlock(ctx)
	if err != nil {
		log.Println("Vault not initialized or failed to unlock")
		log.Println("Please initialize the vault using the CLI:")
		log.Println("  ./secure-vault-cli init")
		log.Println("\nOr use the API: POST /api/v2/init")
	} else {
		log.Println("✓ Vault unlocked successfully")
		rotationInfo := vaultService.GetRotationInfo()
		log.Printf("  Current Key Iteration: %d", rotationInfo.CurrentIteration)
		log.Printf("  Next Rotation: %s", rotationInfo.NextRotation.Format("2006-01-02 15:04:05"))
	}

	// Create API
	apiV2 := api.NewAPIV2(vaultService)
	router := apiV2.SetupRouter()

	// Start server
	log.Printf("Server listening on http://localhost:%s", port)
	log.Println("\nAPI Endpoints:")
	log.Println("  POST /api/v2/init                - Initialize vault")
	log.Println("  POST /api/v2/unlock              - Unlock vault")
	log.Println("  POST /api/v2/lock                - Lock vault")
	log.Println("  GET  /api/v2/status              - Get vault status")
	log.Println("  POST /api/v2/secrets             - Store secret")
	log.Println("  GET  /api/v2/secrets             - Get secret")
	log.Println("  POST /api/v2/export/passphrase   - Export master key")
	log.Println("  POST /api/v2/import/passphrase   - Import master key")
	log.Println("  POST /api/v2/export/secrets      - Export all secrets")
	log.Println("  POST /api/v2/decrypt/secrets     - Decrypt secrets export")

	// Graceful shutdown
	go func() {
		if err := router.Run(":" + port); err != nil {
			log.Fatalf("Failed to start server: %v", err)
		}
	}()

	// Wait for interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")
	vaultService.Lock()
	log.Println("Vault locked. Goodbye!")
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		var intValue int
		fmt.Sscanf(value, "%d", &intValue)
		return intValue
	}
	return defaultValue
}
