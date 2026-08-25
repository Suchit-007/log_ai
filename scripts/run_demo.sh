#!/bin/bash
# ULPF Demo Script
# Starts the server and ingests sample data

set -e

echo "🚀 Starting ULPF — Universal Log Pre-processing Framework"
echo "=================================================="

# Navigate to project root
cd "$(dirname "$0")/.."

# Install dependencies
echo "📦 Installing dependencies..."
cd backend
pip install -r requirements.txt -q 2>/dev/null || pip install -r requirements.txt
cd ..

# Generate sample data
echo "📊 Generating sample log data..."
cd backend
python -c "
import sys
sys.path.insert(0, '.')
from scripts.generate_test_data import generate_all_logs
import json
logs = generate_all_logs(200)
with open('../data/sample_logs.json', 'w') as f:
    json.dump(logs, f)
print(f'Generated {len(logs)} sample logs')
" 2>/dev/null || echo "Sample data generation skipped (will use API)"
cd ..

# Start server
echo "🌐 Starting API server on http://localhost:8000"
echo "📊 Dashboard: http://localhost:8000"
echo "📚 API Docs: http://localhost:8000/docs"
echo ""
echo "Press Ctrl+C to stop"
echo ""

cd backend
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
