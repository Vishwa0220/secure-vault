package main

import (
	"context"
	"fmt"
	"io/ioutil"
	"os"
	"time"

	"secure-vault/pkg/keystore"
	"secure-vault/pkg/vault"

	"github.com/spf13/cobra"
)

const (
	DefaultMongoURI      = "mongodb://localhost:27017"
	DefaultDBName        = "secure_vault_v2"
	DefaultRotationHours = 24
)

var (
	mongoURI      string
	dbName        string
	rotationHours int
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "secure-vault-cli",
		Short: "Secure Vault V2 CLI - Distributed Keystore with Auto-Rotation",
		Long: `Secure Vault V2 - Enterprise-grade secret management with:
- Distributed keystore (5 fragments across filesystem + MongoDB)
- Automatic key rotation (configurable interval)
- Passphrase-protected backup/restore
- Bulk credentials export

NO passphrases required for normal operation!`,
	}

	// Global flags
	rootCmd.PersistentFlags().StringVar(&mongoURI, "mongo-uri", DefaultMongoURI, "MongoDB connection URI")
	rootCmd.PersistentFlags().StringVar(&dbName, "db-name", DefaultDBName, "Database name")
	rootCmd.PersistentFlags().IntVar(&rotationHours, "rotation-hours", DefaultRotationHours, "Key rotation interval in hours")

	// Commands
	rootCmd.AddCommand(initCmd())
	rootCmd.AddCommand(putCmd())
	rootCmd.AddCommand(getCmd())
	rootCmd.AddCommand(statusCmd())
	rootCmd.AddCommand(exportCmd())
	rootCmd.AddCommand(importCmd())
	rootCmd.AddCommand(exportAllCmd())
	rootCmd.AddCommand(decryptExportCmd())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func initCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize a new vault (NO passphrase needed)",
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Initialize(ctx); err != nil {
				return err
			}

			fmt.Println("✓ Vault initialized successfully!")
			fmt.Println("\nKeystore Details:")
			fmt.Println("  Type: Distributed (5 fragments)")
			fmt.Println("  Fragments:")
			fmt.Println("    - /var/lib/secure-vault/fragment1.enc")
			fmt.Println("    - /opt/secure-vault/fragment2.enc")
			fmt.Println("    - /etc/secure-vault/.fragment3.enc")
			fmt.Println("    - /usr/local/share/vault/fragment4.enc")
			fmt.Println("    - MongoDB (encrypted)")
			fmt.Printf("  Auto-rotation: Every %d hours\n", rotationHours)
			fmt.Println("\n⚠️  IMPORTANT: Create a backup using 'export-passphrase' command!")

			return nil
		},
	}
}

func putCmd() *cobra.Command {
	var metadata map[string]string

	cmd := &cobra.Command{
		Use:   "put <secret-id> <value>",
		Short: "Store a secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Unlock(ctx); err != nil {
				return err
			}
			defer v.Lock()

			secretID := args[0]
			value := args[1]

			if err := v.PutSecret(ctx, secretID, []byte(value), metadata); err != nil {
				return err
			}

			fmt.Printf("✓ Secret '%s' stored successfully\n", secretID)
			return nil
		},
	}

	cmd.Flags().StringToStringVar(&metadata, "metadata", nil, "Secret metadata (key=value pairs)")
	return cmd
}

func getCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <secret-id>",
		Short: "Retrieve a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Unlock(ctx); err != nil {
				return err
			}
			defer v.Lock()

			secretID := args[0]
			plaintext, version, err := v.GetSecret(ctx, secretID, 0)
			if err != nil {
				return err
			}

			fmt.Printf("Secret ID: %s\n", secretID)
			fmt.Printf("Version: %d\n", version)
			fmt.Printf("Value: %s\n", string(plaintext))

			return nil
		},
	}
}

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show vault status and rotation info",
		RunE: func(cmd *cobra.Command, args []string) error {
			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Unlock(ctx); err != nil {
				return err
			}
			defer v.Lock()

			fmt.Println("Vault Status:")
			fmt.Printf("  Unlocked: %v\n", v.IsUnlocked())
			fmt.Println("  Keystore: Distributed (5 fragments)")
			fmt.Println("  Security: ⭐⭐⭐⭐ (4/5)")

			rotationInfo := v.GetRotationInfo()
			fmt.Println("\nRotation Status:")
			fmt.Printf("  Current Iteration: %d\n", rotationInfo.CurrentIteration)
			fmt.Printf("  Last Rotation: %s\n", rotationInfo.LastRotation.Format("2006-01-02 15:04:05"))
			fmt.Printf("  Next Rotation: %s\n", rotationInfo.NextRotation.Format("2006-01-02 15:04:05"))
			fmt.Printf("  Rotation Interval: %s\n", rotationInfo.RotationInterval)

			return nil
		},
	}
}

func exportCmd() *cobra.Command {
	var (
		passphrase string
		outputFile string
	)

	cmd := &cobra.Command{
		Use:   "export-passphrase",
		Short: "Export master key encrypted with passphrase (for backup/DR)",
		Long: `Creates a passphrase-protected backup of the master key.
This allows you to:
- Restore the vault on a new environment
- Recover from key fragment corruption
- Migrate to a new server

IMPORTANT: Use a strong passphrase (min 16 characters)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if passphrase == "" {
				fmt.Print("Enter passphrase (min 16 chars): ")
				fmt.Scanln(&passphrase)
			}

			if len(passphrase) < 16 {
				return fmt.Errorf("passphrase must be at least 16 characters")
			}

			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Unlock(ctx); err != nil {
				return err
			}
			defer v.Lock()

			export, err := v.ExportWithPassphrase(ctx, passphrase)
			if err != nil {
				return err
			}

			jsonData, err := export.ExportToJSON()
			if err != nil {
				return err
			}

			// Save to file or stdout
			if outputFile != "" {
				if err := ioutil.WriteFile(outputFile, []byte(jsonData), 0600); err != nil {
					return err
				}
				fmt.Printf("✓ Master key exported to: %s\n", outputFile)
			} else {
				fmt.Println(jsonData)
			}

			fmt.Println("\n⚠️  Keep this export secure! Anyone with the passphrase can restore your vault.")

			return nil
		},
	}

	cmd.Flags().StringVarP(&passphrase, "passphrase", "p", "", "Passphrase for encryption (will prompt if not provided)")
	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file (default: stdout)")

	return cmd
}

func importCmd() *cobra.Command {
	var (
		passphrase string
		inputFile  string
	)

	cmd := &cobra.Command{
		Use:   "import-passphrase",
		Short: "Import master key from passphrase-protected backup",
		Long: `Restores the vault from a passphrase-protected backup.
Use this to:
- Restore vault on a new environment
- Recover from key fragment corruption
- Migrate from another server`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if inputFile == "" {
				return fmt.Errorf("input file is required (--input)")
			}

			if passphrase == "" {
				fmt.Print("Enter passphrase: ")
				fmt.Scanln(&passphrase)
			}

			// Read export file
			exportData, err := ioutil.ReadFile(inputFile)
			if err != nil {
				return fmt.Errorf("failed to read file: %w", err)
			}

			// Parse export
			export, err := keystore.ImportFromJSON(string(exportData))
			if err != nil {
				return fmt.Errorf("invalid export file: %w", err)
			}

			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.ImportFromPassphrase(ctx, export, passphrase); err != nil {
				return err
			}

			fmt.Println("✓ Vault restored successfully from backup!")
			fmt.Println("  Master key re-distributed to 5 fragments")
			fmt.Println("  Vault is now unlocked and ready to use")

			return nil
		},
	}

	cmd.Flags().StringVarP(&passphrase, "passphrase", "p", "", "Passphrase for decryption (will prompt if not provided)")
	cmd.Flags().StringVarP(&inputFile, "input", "i", "", "Input file containing export data (required)")
	cmd.MarkFlagRequired("input")

	return cmd
}

func exportAllCmd() *cobra.Command {
	var (
		passphrase string
		outputFile string
	)

	cmd := &cobra.Command{
		Use:   "export-all",
		Short: "Export all secrets decrypted (protected by passphrase)",
		Long: `Exports all secrets in plaintext, encrypted with a passphrase.
Use this to:
- Download all credentials for migration
- Create offline backup of secrets
- Bulk export for disaster recovery

IMPORTANT: Use a strong passphrase (min 16 characters)`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if passphrase == "" {
				fmt.Print("Enter passphrase (min 16 chars): ")
				fmt.Scanln(&passphrase)
			}

			if len(passphrase) < 16 {
				return fmt.Errorf("passphrase must be at least 16 characters")
			}

			v, err := vault.NewVaultServiceV2(mongoURI, dbName, time.Duration(rotationHours)*time.Hour)
			if err != nil {
				return err
			}

			ctx := context.Background()
			if err := v.Unlock(ctx); err != nil {
				return err
			}
			defer v.Lock()

			export, err := v.ExportAllSecrets(ctx, passphrase)
			if err != nil {
				return err
			}

			jsonData, err := export.ToJSON()
			if err != nil {
				return err
			}

			// Save to file or stdout
			if outputFile != "" {
				if err := ioutil.WriteFile(outputFile, []byte(jsonData), 0600); err != nil {
					return err
				}
				fmt.Printf("✓ %d secrets exported to: %s\n", export.SecretCount, outputFile)
			} else {
				fmt.Println(jsonData)
			}

			fmt.Println("\n⚠️  This export contains all your secrets! Keep it secure!")

			return nil
		},
	}

	cmd.Flags().StringVarP(&passphrase, "passphrase", "p", "", "Passphrase for encryption (will prompt if not provided)")
	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file (default: stdout)")

	return cmd
}

func decryptExportCmd() *cobra.Command {
	var (
		passphrase string
		inputFile  string
	)

	cmd := &cobra.Command{
		Use:   "decrypt-export",
		Short: "Decrypt an exported secrets file",
		Long: `Decrypts a secrets export file created with 'export-all'.
Shows all decrypted secrets.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if inputFile == "" {
				return fmt.Errorf("input file is required (--input)")
			}

			if passphrase == "" {
				fmt.Print("Enter passphrase: ")
				fmt.Scanln(&passphrase)
			}

			// Read export file
			exportData, err := ioutil.ReadFile(inputFile)
			if err != nil {
				return fmt.Errorf("failed to read file: %w", err)
			}

			// Parse export
			export, err := vault.SecretExportFromJSON(string(exportData))
			if err != nil {
				return fmt.Errorf("invalid export file: %w", err)
			}

			// Decrypt
			if err := export.DecryptWithPassphrase(passphrase); err != nil {
				return err
			}

			fmt.Printf("✓ Export decrypted successfully\n")
			fmt.Printf("  Secret count: %d\n", export.SecretCount)
			fmt.Printf("  Export timestamp: %s\n\n", export.ExportTimestamp.Format("2006-01-02 15:04:05"))

			fmt.Println("Secrets:")
			for _, secret := range export.Secrets {
				fmt.Printf("\n  ID: %s\n", secret.SecretID)
				fmt.Printf("  Value: %s\n", secret.Value)
				fmt.Printf("  Version: %d\n", secret.Version)
				fmt.Printf("  Created: %s\n", secret.CreatedAt.Format("2006-01-02 15:04:05"))
				if len(secret.Metadata) > 0 {
					fmt.Printf("  Metadata: %v\n", secret.Metadata)
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&passphrase, "passphrase", "p", "", "Passphrase for decryption (will prompt if not provided)")
	cmd.Flags().StringVarP(&inputFile, "input", "i", "", "Input file containing export data (required)")
	cmd.MarkFlagRequired("input")

	return cmd
}
