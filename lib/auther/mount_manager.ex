defmodule Auther.MountManager do
  @moduledoc """
  Manages network share mounts. Reads share config, mounts on auth,
  unmounts on logout, monitors mount health.
  """
  use GenServer
  require Logger

  defstruct shares: [], mounted: []

  def start_link(_opts) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  def mount_all, do: GenServer.call(__MODULE__, :mount_all, 30_000)
  def unmount_all, do: GenServer.call(__MODULE__, :unmount_all)
  def status, do: GenServer.call(__MODULE__, :status)

  def add_share(url, opts \\ []) do
    GenServer.call(__MODULE__, {:add_share, url, opts})
  end

  @impl true
  def init(_) do
    shares = load_share_config()
    {:ok, %__MODULE__{shares: shares}}
  end

  @impl true
  def handle_call(:mount_all, _from, state) do
    mounted =
      Enum.reduce(state.shares, [], fn share, acc ->
        case mount_share(share) do
          {:ok, path} ->
            Logger.info("Mounted #{share.url} at #{path}")
            [%{share | mount_point: path} | acc]

          {:error, reason} ->
            Logger.warning("Failed to mount #{share.url}: #{inspect(reason)}")
            acc
        end
      end)

    {:reply, {:ok, length(mounted)}, %{state | mounted: mounted}}
  end

  def handle_call(:unmount_all, _from, state) do
    Enum.each(state.mounted, fn share ->
      case ExNetfs.unmount(share.mount_point) do
        :ok -> Logger.info("Unmounted #{share.mount_point}")
        {:error, r} -> Logger.warning("Failed to unmount #{share.mount_point}: #{inspect(r)}")
      end
    end)

    {:reply, :ok, %{state | mounted: []}}
  end

  def handle_call(:status, _from, state) do
    info = %{
      configured: length(state.shares),
      mounted: Enum.map(state.mounted, & &1.mount_point),
      active: Enum.filter(state.mounted, fn s -> ExNetfs.mounted?(s.mount_point) end)
              |> length()
    }

    {:reply, info, state}
  end

  def handle_call({:add_share, url, opts}, _from, state) do
    share = %{url: url, opts: opts, mount_point: nil}
    {:reply, :ok, %{state | shares: [share | state.shares]}}
  end

  # --- Private ---

  defp mount_share(%{url: url, opts: opts}) do
    mount_opts = [open_options: [:no_ui]] ++ (opts || [])

    case ExNetfs.mount(url, mount_opts) do
      {:ok, [path | _]} -> {:ok, path}
      {:ok, []} -> {:error, :no_mountpoint}
      {:error, reason} -> {:error, reason}
    end
  end

  defp load_share_config do
    # TODO: Load from config file or AD user attributes
    # For now, return empty - shares added at runtime or via config
    Application.get_env(:auther, :shares, [])
    |> Enum.map(fn {url, opts} -> %{url: url, opts: opts, mount_point: nil} end)
  end
end
