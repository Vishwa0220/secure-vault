#!/bin/bash
set -e

echo "========================================"
echo "Secure Vault - Setup Script"
echo "========================================"
echo ""

# Check prerequisites
echo "Checking prerequisites..."

if ! command -v docker &> /dev/null; then
    echo "Error: Docker is not installed"
    exit 1
fi

if ! command -v docker compose &> /dev/null; then
    echo "Error: Docker Compose is not installed"
    exit 1
fi

echo "✓ Docker found"
echo "✓ Docker Compose found"
echo ""

# Build and start services
echo "Building Docker images..."
docker compose build

echo ""
echo "Starting services..."
docker compose up -d

echo ""
echo "Waiting for services to be ready..."
sleep 5

# Check health
if curl -s http://localhost:8080/health > /dev/null 2>&1; then
    echo "✓ Vault API is healthy"
else
    echo "Warning: Vault API may not be ready yet"
fi

echo ""
echo "========================================"
echo "Setup complete!"
echo "========================================"
echo ""
echo "🌐 Web Interface: http://localhost:8080"
echo "   → Beautiful UI for managing secrets"
echo "   → Real-time status and console output"
echo "   → One-click backup and audit verification"
echo ""
echo "🔧 API URL: http://localhost:8080/api/v1"
echo "   Health check: curl http://localhost:8080/health"
echo ""
echo "📱 Usage Options:"
echo ""
echo "Option 1: Web Interface (Recommended)"
echo "  1. Open browser: http://localhost:8080"
echo "  2. Click 'Initialize' tab and create passphrase"
echo "  3. Start managing secrets!"
echo ""
echo "Option 2: CLI Tool"
echo "  1. Build CLI: go build -o vault-cli ./cmd/cli"
echo "  2. Initialize vault: ./vault-cli init"
echo "  3. Start using: ./vault-cli --help"
echo ""
echo "Option 3: CLI from Docker"
echo "  docker compose exec vault-server /usr/local/bin/vault-cli init"
echo ""
echo "📚 Documentation:"
echo "  - README.md - Complete guide"
echo "  - WEB_UI_GUIDE.md - Web interface guide"
echo "  - SECURITY.md - Cryptographic implementation details"
echo "  - EXAMPLES.md - Usage examples"
echo ""
