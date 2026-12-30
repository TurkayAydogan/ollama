<#
.SYNOPSIS
    SecScript-RAG Automated Setup & Ollama Embedding Script for Windows PowerShell.
    Team 17 (Takım 17) — Secure Coding (CENG472) & Scripting Languages.
.EXAMPLE
    .\setup_windows.ps1
    .\setup_windows.ps1 -EmbedModel nomic-embed-text -CpuOnly
#>

[CmdletBinding()]
param(
    [ValidateSet('bge-m3', 'nomic-embed-text')]
    [string]$EmbedModel = 'bge-m3',

    [ValidatePattern('^[a-zA-Z0-9._:/-]+$')]
    [string]$LlmBaseModel = 'qwen2.5:3b',

    [string]$OllamaUrl = 'http://127.0.0.1:11434',

    [switch]$CpuOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Push-Location -LiteralPath $PSScriptRoot
try {
    Write-Host "================================================================"
    Write-Host " SecScript-RAG — Windows Setup & Ollama Embedding Pipeline"
    Write-Host " Team 17 | Base LLM: $LlmBaseModel | Embedder: $EmbedModel"
    Write-Host "================================================================"

    $ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
    if (-not $ollamaCmd) {
        $fallbackExe = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
        if (Test-Path -LiteralPath $fallbackExe) {
            $ollamaExe = $fallbackExe
        } else {
            throw "Ollama CLI not found. Install via 'winget install Ollama.Ollama' or https://ollama.com/download"
        }
    } else {
        $ollamaExe = $ollamaCmd.Source
    }

    Write-Host "[1/4] Pulling lightweight CPU generator model: $LlmBaseModel"
    & $ollamaExe pull $LlmBaseModel
    if ($LASTEXITCODE -ne 0) { throw "Failed to pull $LlmBaseModel" }

    Write-Host "[2/4] Pulling embedding model: $EmbedModel"
    & $ollamaExe pull $EmbedModel
    if ($LASTEXITCODE -ne 0) { throw "Failed to pull $EmbedModel" }

    Write-Host "[3/4] Creating custom grounded model: secscript-rag"
    & $ollamaExe create secscript-rag -f .\Modelfile
    if ($LASTEXITCODE -ne 0) { throw "Failed to create secscript-rag model" }

    Write-Host "[4/4] Installing minimal Python dependencies and building vector index..."
    & python -m pip install --quiet -r .\requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Failed to install Python requirements" }

    $ingestArgs = @(
        '-m', 'rag_engine.ingest',
        '--kb', '.\knowledge_base',
        '--out', '.\vector_store',
        '--ollama-url', $OllamaUrl,
        '--embed-model', $EmbedModel
    )
    if ($CpuOnly) {
        $ingestArgs += '--cpu-only'
    }

    & python @ingestArgs
    if ($LASTEXITCODE -ne 0) { throw "RAG ingestion failed" }

    Write-Host ""
    Write-Host "Setup complete! Launch Web UI or CLI scanner:"
    Write-Host '  python -m streamlit run web_ui/app.py --server.address 127.0.0.1 --server.port 8501'
    Write-Host '  python -m audit_engine demo_examples/ --mode fast'
}
finally {
    Pop-Location
}
