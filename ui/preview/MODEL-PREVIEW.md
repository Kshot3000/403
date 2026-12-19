# Local-model preview

Open `ui/preview/` using the incident console's local HTTP instructions, then choose **Local model**. The preview reads only the first 24 bytes of a selected file. It handles little-endian GGUF v3 using the [ggml header specification](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md). The declared tensor count is informational; even a recognizable header can belong to an incomplete file. No model is persisted, downloaded, verified, or loaded. Selecting a file does not send requests.

The native app must separately check the approved artifact and license, verify its integrity, then test actual compatibility and memory at the packaged build. This branch doesn't change the service, models, site landing page, or inference.
