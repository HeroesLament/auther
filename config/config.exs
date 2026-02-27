import Config

config :auther,
  default_realm: "AD.EXAMPLE.COM",
  # Shares to auto-mount on login
  # Format: [{"smb://server/share", [opts]}]
  shares: []

config :logger,
  level: :info
