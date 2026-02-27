defmodule Auther do
  @moduledoc """
  Auther - macOS Kerberos authentication menu bar app.

  A NoMAD-like tool built with Elixir, providing:
  - Kerberos authentication (kinit/klist/kdestroy) via ex_krb5
  - Credential storage in macOS Keychain via ex_keychain
  - Active Directory user lookups via ex_open_directory
  - Biometric gating via ex_local_auth
  - Network share mounting via ex_netfs
  - Native SwiftUI menu bar UI via mgui_ex

  ## Quick Start

      # Login with password
      Auther.login("mac.w", "password")

      # Check status
      Auther.status()

      # Mount configured shares
      Auther.mount_shares()

      # Logout
      Auther.logout()
  """

  defdelegate login(principal, password), to: Auther.AuthServer
  defdelegate login_keychain(), to: Auther.AuthServer
  defdelegate logout(), to: Auther.AuthServer
  defdelegate status(), to: Auther.AuthServer

  def mount_shares, do: Auther.MountManager.mount_all()
  def mount_status, do: Auther.MountManager.status()
end
