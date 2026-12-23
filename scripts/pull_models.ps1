# Pull the local models used by configs/default.yaml and configs/ci.yaml (Windows PowerShell).
$ErrorActionPreference = "Stop"
ollama pull qwen2.5:7b-instruct    # target + attacker
ollama pull llama3.1:8b            # judge (different family from the target)
ollama pull qwen2.5:1.5b-instruct  # CI gate
Write-Output "Models ready. Try: redloop chat -c configs/default.yaml"
