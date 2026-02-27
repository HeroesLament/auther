defmodule Auther.MixProject do
  use Mix.Project

  def project do
    [
      app: :auther,
      version: "0.1.2",
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:logger],
      mod: {Auther.Application, []}
    ]
  end

  defp deps do
    [
      # Native macOS libraries
      {:ex_krb5, "~> 0.1"},
      {:ex_keychain, "~> 0.1"},
      {:ex_local_auth, "~> 0.1"},
      {:ex_open_directory, "~> 0.1"},
      {:ex_netfs, "~> 0.1"},

      # SwiftUI menu bar UI
      {:mgui_ex, "~> 0.1"},

      # Elixir deps
      {:jason, "~> 1.4"}
    ]
  end
end
