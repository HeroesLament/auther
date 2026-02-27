defmodule Auther.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children = [
      # Core state machine — tracks auth lifecycle
      Auther.AuthServer,
      # Monitors network changes and Kerberos ticket expiry
      Auther.TicketWatcher,
      # Manages SMB share mounts
      Auther.MountManager,
      # AD → local account sync
      Auther.SyncManager,
      # SwiftUI menu bar runtime (must start before SceneManager)
      MguiEx.SwiftPort,
      # Scene manager — starts MenuScene and routes UI events
      {MguiEx.SceneManager, scenes: [Auther.MenuScene]}
    ]

    opts = [strategy: :one_for_one, name: Auther.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
