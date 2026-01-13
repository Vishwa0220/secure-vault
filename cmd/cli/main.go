package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	apiURL string
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "vault-cli",
		Short: "Secure Vault CLI - Offline secret management",
		Long:  "A secure, offline secret management CLI using libsodium cryptography",
	}

	rootCmd.PersistentFlags().StringVar(&apiURL, "api", "http://localhost:8080", "API server URL")

	// Commands
	rootCmd.AddCommand(initCmd())
	rootCmd.AddCommand(unlockCmd())
	rootCmd.AddCommand(lockCmd())
	rootCmd.AddCommand(statusCmd())
	rootCmd.AddCommand(putCmd())
	rootCmd.AddCommand(getCmd())
	rootCmd.AddCommand(rotateCmd())
	rootCmd.AddCommand(backupCmd())
	rootCmd.AddCommand(verifyAuditCmd())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func initCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize a new vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			passphrase, err := readPassphrase("Enter passphrase: ")
			if err != nil {
				return err
			}

			confirm, err := readPassphrase("Confirm passphrase: ")
			if err != nil {
				return err
			}

			if passphrase != confirm {
				return fmt.Errorf("passphrases do not match")
			}

			payload := map[string]string{"passphrase": passphrase}
			resp, err := apiPost("/api/v1/init", payload)
			if err != nil {
				return err
			}

			fmt.Println("✓ Vault initialized successfully")
			fmt.Println(resp["message"])
			return nil
		},
	}
}

func unlockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unlock",
		Short: "Unlock the vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			passphrase, err := readPassphrase("Enter passphrase: ")
			if err != nil {
				return err
			}

			payload := map[string]string{"passphrase": passphrase}
			resp, err := apiPost("/api/v1/unlock", payload)
			if err != nil {
				return err
			}

			fmt.Println("✓ Vault unlocked successfully")
			fmt.Println(resp["message"])
			return nil
		},
	}
}

func lockCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Lock the vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiPost("/api/v1/lock", nil)
			if err != nil {
				return err
			}

			fmt.Println("✓ Vault locked successfully")
			fmt.Println(resp["message"])
			return nil
		},
	}
}

func statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check vault status",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiGet("/api/v1/status")
			if err != nil {
				return err
			}

			fmt.Printf("Initialized: %v\n", resp["initialized"])
			fmt.Printf("Unlocked: %v\n", resp["unlocked"])
			return nil
		},
	}
}

func putCmd() *cobra.Command {
	var metadataJSON string

	cmd := &cobra.Command{
		Use:   "put <secret-id> <value>",
		Short: "Store a secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			secretID := args[0]
			value := args[1]

			payload := map[string]interface{}{
				"secret_id": secretID,
				"value":     value,
			}

			if metadataJSON != "" {
				var metadata map[string]string
				if err := json.Unmarshal([]byte(metadataJSON), &metadata); err != nil {
					return fmt.Errorf("invalid metadata JSON: %w", err)
				}
				payload["metadata"] = metadata
			}

			resp, err := apiPost("/api/v1/secrets", payload)
			if err != nil {
				return err
			}

			fmt.Printf("✓ Secret '%s' stored successfully\n", secretID)
			fmt.Println(resp["message"])
			return nil
		},
	}

	cmd.Flags().StringVar(&metadataJSON, "metadata", "", "Metadata as JSON string")
	return cmd
}

func getCmd() *cobra.Command {
	var version int

	cmd := &cobra.Command{
		Use:   "get <secret-id>",
		Short: "Retrieve a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			secretID := args[0]

			url := fmt.Sprintf("/api/v1/secrets?secret_id=%s", secretID)
			if version > 0 {
				url = fmt.Sprintf("%s&version=%d", url, version)
			}

			resp, err := apiGet(url)
			if err != nil {
				return err
			}

			fmt.Printf("Secret ID: %s\n", resp["secret_id"])
			fmt.Printf("Version: %.0f\n", resp["version"])
			fmt.Printf("Value: %s\n", resp["value"])
			return nil
		},
	}

	cmd.Flags().IntVar(&version, "version", 0, "Specific version to retrieve (0 = current)")
	return cmd
}

func rotateCmd() *cobra.Command {
	var gracePeriodHours int

	cmd := &cobra.Command{
		Use:   "rotate <secret-id> <new-value>",
		Short: "Rotate a secret",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			secretID := args[0]
			newValue := args[1]

			payload := map[string]interface{}{
				"secret_id":          secretID,
				"new_value":          newValue,
				"grace_period_hours": gracePeriodHours,
			}

			resp, err := apiPost("/api/v1/secrets/rotate", payload)
			if err != nil {
				return err
			}

			fmt.Printf("✓ Secret '%s' rotated successfully\n", secretID)
			fmt.Printf("Grace period: %d hours\n", gracePeriodHours)
			fmt.Println(resp["message"])
			return nil
		},
	}

	cmd.Flags().IntVar(&gracePeriodHours, "grace-period", 24, "Grace period in hours")
	return cmd
}

func backupCmd() *cobra.Command {
	var outputFile string

	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Create encrypted backup",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiGetRaw("/api/v1/backup")
			if err != nil {
				return err
			}

			if outputFile == "" {
				fmt.Println(string(resp))
			} else {
				if err := os.WriteFile(outputFile, resp, 0600); err != nil {
					return fmt.Errorf("failed to write backup: %w", err)
				}
				fmt.Printf("✓ Backup saved to %s\n", outputFile)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file (default: stdout)")
	return cmd
}

func verifyAuditCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify-audit",
		Short: "Verify audit log integrity",
		RunE: func(cmd *cobra.Command, args []string) error {
			resp, err := apiGet("/api/v1/audit/verify")
			if err != nil {
				return err
			}

			valid := resp["valid"].(bool)
			if valid {
				fmt.Println("✓ Audit log is valid - no tampering detected")
			} else {
				fmt.Println("✗ Audit log integrity check FAILED - tampering detected!")
				if errors, ok := resp["errors"].([]interface{}); ok && len(errors) > 0 {
					fmt.Println("\nErrors:")
					for _, e := range errors {
						fmt.Printf("  - %v\n", e)
					}
				}
				os.Exit(1)
			}
			return nil
		},
	}
}

// Helper functions

func readPassphrase(prompt string) (string, error) {
	fmt.Print(prompt)
	bytePassword, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Println()
	if err != nil {
		return "", err
	}
	return string(bytePassword), nil
}

func apiPost(path string, payload interface{}) (map[string]interface{}, error) {
	var body io.Reader
	if payload != nil {
		jsonData, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewBuffer(jsonData)
	}

	resp, err := http.Post(apiURL+path, "application/json", body)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		var errResp map[string]interface{}
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			if errMsg, ok := errResp["error"].(string); ok {
				return nil, fmt.Errorf("API error: %s", errMsg)
			}
		}
		return nil, fmt.Errorf("API error: %s", string(respBody))
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, err
	}

	return result, nil
}

func apiGet(path string) (map[string]interface{}, error) {
	resp, err := http.Get(apiURL + path)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		var errResp map[string]interface{}
		if err := json.Unmarshal(respBody, &errResp); err == nil {
			if errMsg, ok := errResp["error"].(string); ok {
				return nil, fmt.Errorf("API error: %s", errMsg)
			}
		}
		return nil, fmt.Errorf("API error: %s", string(respBody))
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, err
	}

	return result, nil
}

func apiGetRaw(path string) ([]byte, error) {
	resp, err := http.Get(apiURL + path)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("API error: %s", string(respBody))
	}

	return respBody, nil
}
