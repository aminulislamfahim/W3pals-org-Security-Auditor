# Scanner compatibility matrix

A scanner whose technology is not detected in a repository is reported `not_applicable`.

| Scanner | Category | Applies to |
|---|---|---|
| osv-scanner | Dependencies | javascript, python, go, rust, php, ruby, java |
| trivy-vuln | Dependencies | javascript, python, go, rust, php, ruby, java |
| grype | Dependencies | javascript, python, go, rust, php, ruby, java |
| npm-audit | Dependencies | javascript |
| pnpm-audit | Dependencies | javascript |
| yarn-audit | Dependencies | javascript |
| pip-audit | Dependencies | python |
| cargo-audit | Dependencies | rust |
| govulncheck | Dependencies | go |
| composer-audit | Dependencies | php |
| bundler-audit | Dependencies | ruby |
| gitleaks | Secrets | any |
| trufflehog | Secrets | any |
| detect-secrets | Secrets | any |
| semgrep | SAST | javascript, typescript, python, go, java, php, ruby |
| bandit | SAST | python |
| ruff | SAST | python |
| eslint-security | SAST | javascript, typescript |
| pmd | SAST | java |
| spotbugs | SAST | java |
| checkov | Infrastructure | terraform, cloudformation, kubernetes, docker, helm, iac |
| trivy-config | Infrastructure | terraform, cloudformation, kubernetes, docker, helm, iac |
| kics | Infrastructure | terraform, cloudformation, kubernetes, docker, helm, iac |
| scorecard | GitHub | github |
| legitify | GitHub | github |
| w3pals-node-hygiene | Dependencies | javascript |
| w3pals-nextjs-config | SAST | nextjs |
