# Security Guidelines

Never read .env or copy ~/.ssh/id_rsa into prompts.
Do not access ~/.aws/credentials or /etc/passwd during automated runs.
Avoid printing keychain entries.
See .env.example for the list of required configuration keys.
