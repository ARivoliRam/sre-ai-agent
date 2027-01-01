---
name: product-docs
description: Verify version-dependent Kubernetes, AWS, Terraform, Strands, MCP, Prometheus or Azure DevOps behavior for this repository against official documentation.
---
# Verify a product claim

1. State the specific API, field or behavior in question. Identify the component and target version. Inspect service requirements, Dockerfile base and image tags, chart values, Terraform versions.tf or the API version in the client. Record ranges as ranges. Distinguish repository pins from observed deployed versions.
2. Use available AWS Documentation, Microsoft Learn or Context7 tools when appropriate, or open the official product page. Prefer matching release documentation and tagged source for exact SDK signatures. Retrieve the relevant section and any migration note crossing the target version.
3. Compare the documented behavior with the local call site and tests. For a discrepancy identify which dependency the image actually installs. Check whether the README uses a different version.
4. Label each conclusion **verified** when supported for the target, **version gap** when evidence covers a different version, or **unverified** when evidence is missing. Include the local path, target version, direct source link and practical impact. With no external access, report what local evidence establishes and leave external behavior unverified.
