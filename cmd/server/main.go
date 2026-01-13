package main

import (
	"fmt"
	"log"
	"os"

	"secure-vault/pkg/api"
	"secure-vault/pkg/vault"
)

func main() {
	// Get MongoDB URI from environment
	mongoURI := os.Getenv("MONGO_URI")
	if mongoURI == "" {
		mongoURI = "mongodb://mongodb:27017"
	}

	dbName := os.Getenv("DB_NAME")
	if dbName == "" {
		dbName = "secure_vault"
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Initialize vault service
	vaultService, err := vault.NewVaultService(mongoURI, dbName)
	if err != nil {
		log.Fatalf("Failed to initialize vault service: %v", err)
	}

	// Create API and setup router
	apiServer := api.NewAPI(vaultService)
	router := apiServer.SetupRouter()

	// Start server
	addr := fmt.Sprintf(":%s", port)
	log.Printf("Starting Secure Vault API server on %s", addr)
	log.Printf("MongoDB: %s, Database: %s", mongoURI, dbName)

	if err := router.Run(addr); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
