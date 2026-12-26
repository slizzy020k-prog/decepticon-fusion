# Local inference compatibility

Fusion talks to an inference service through HTTP. It does not load model files
or install model runtimes itself. Providers remain responsible for loading and
unloading models, selecting CPU/GPU layers, and managing their context cache.

## Supported provider contracts

| Provider | Integration in Fusion | Format/runtime boundary |
|---|---|---|
| Ollama | Model discovery, provider metadata, NDJSON streaming, cancellation, and JSON response requests | Formats and accelerators depend on the installed Ollama release and model. Fusion does not download weights. |
| LM Studio | OpenAI-compatible model listing and chat-completion SSE | Runtime-managed formats and hardware offload are outside Fusion's control. |
| llama.cpp server | OpenAI-compatible model listing and chat-completion SSE | GGUF can be used when the running server exposes the supported API. Fusion does not open GGUF files directly. |
| Other local OpenAI-compatible services | User-configured endpoint, optional model discovery, custom model IDs, and chat-completion SSE | A service must implement the endpoints and streaming format Fusion uses. Registering an ID does not establish compatibility. |

Custom model registration is local-provider-only. It stores the exact model ID
and an optional operator-supplied context value. Fusion does not infer the
model's architecture, quantization, tool support, context-cache size, VRAM
usage, or response quality. A successful provider connection test only checks
the provider's model-list endpoint; it does not run inference.

## Hardware and resource limits

Fusion reports available system RAM and disk space. NVIDIA dedicated and free
VRAM are reported only when `nvidia-smi` responds. AMD GPU utilization, shared
GPU memory, and per-model GPU allocation are not detected. A missing GPU report
means “not detected by this implementation,” not “no GPU exists.”

The LITE, STANDARD, and PERFORMANCE profiles set Fusion worker and context
limits. They do not set provider-specific GPU layers, start or stop providers,
or guarantee that a model fits. Use the provider's own diagnostics to inspect
CPU/GPU offload and context-cache allocation. Model file size is provider
metadata where supplied; Fusion does not estimate download size or fabricate
runtime benchmarks.

## Not integrated or verified

- Hugging Face Transformers requires a separate provider that exposes a
  compatible HTTP API; Fusion has no direct Transformers runtime.
- AirLLM and other layer-streaming runtimes are not integrated or tested.
- GGUF files are not directly compatible with AirLLM by assumption. Use a
  runtime that explicitly supports the model format and exposes an API Fusion
  supports.
- Real inference, token-per-second speed, time-to-first-token, model unloading,
  and GPU memory utilization during inference have not been verified in the
  current development environment.
- Fusion's endpoint and redirect checks are application controls, not a
  substitute for OS firewall rules or complete network isolation.
