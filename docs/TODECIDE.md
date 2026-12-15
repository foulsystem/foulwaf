# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

- **Track the next HAProxy before it releases?** A weekly, non-required CI job running `e2e/` against HAProxy's development branch, opening one labelled issue on failure (speculaire's `next-runtimes.yml` pattern). Proposed default: no until D23's `e2e-nightly` exists and has been stable for a while; then decide.
- **Ship a container image?** D49 ships static musl binaries meant for `scratch`/distroless images users build. Proposed default: no image of our own; revisit when a deployment (n42-gateway, D19) asks for a published image — that would also decide signing and scanning (speculaire's `image.yml`/`image-scan.yml`).
