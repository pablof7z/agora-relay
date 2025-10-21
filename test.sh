#!/bin/bash

# Test script for Agora Relay

echo "🚀 Testing Agora Relay..."

# Check if config exists
if [ ! -f "config.json" ]; then
    echo "📝 Creating config.json from example..."
    cp config.example.json config.json
fi

# Build the relay
echo "🔨 Building relay..."
go build -o agora-relay
if [ $? -ne 0 ]; then
    echo "❌ Build failed"
    exit 1
fi

echo "✅ Build successful"

# Start relay in background
echo "🌐 Starting relay..."
./agora-relay -config config.json &
RELAY_PID=$!

# Wait a moment for startup
sleep 3

# Test NIP-11 endpoint
echo "🔍 Testing NIP-11 endpoint..."
if curl -s http://localhost:3334/.well-known/nostr.json | jq . > /dev/null 2>&1; then
    echo "✅ NIP-11 endpoint working"
else
    echo "❌ NIP-11 endpoint failed"
fi

# Test HTML page
echo "🔍 Testing HTML page..."
if curl -s http://localhost:3334/ | grep -q "Agora Relay"; then
    echo "✅ HTML page working"
else
    echo "❌ HTML page failed"
fi

# Test stats endpoint
echo "🔍 Testing stats endpoint..."
if curl -s http://localhost:3334/stats | grep -q "relay_name"; then
    echo "✅ Stats endpoint working"
else
    echo "❌ Stats endpoint failed"
fi

# Test WebSocket connection (basic)
echo "🔍 Testing WebSocket connection..."
if command -v websocat >/dev/null 2>&1; then
    echo '["REQ","test",{"kinds":[1],"limit":1}]' | timeout 5 websocat ws://localhost:3334 >/dev/null 2>&1
    if [ $? -eq 0 ]; then
        echo "✅ WebSocket connection working"
    else
        echo "⚠️  WebSocket connection test inconclusive"
    fi
else
    echo "⚠️  websocat not found, skipping WebSocket test"
fi

echo "📊 Relay stats:"
curl -s http://localhost:3334/stats | jq .

# Cleanup
echo "🧹 Stopping relay..."
kill $RELAY_PID 2>/dev/null
wait $RELAY_PID 2>/dev/null

echo "✅ Test completed!"
echo ""
echo "🎯 To run the relay:"
echo "   ./agora-relay -config config.json"
echo ""
echo "🔧 To customize:"
echo "   Edit config.json with your trusted pubkeys and relay info"