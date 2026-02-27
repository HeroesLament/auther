defmodule Auther.AuthServer do
  @moduledoc """
  Core authentication state machine.

  States:
    :disconnected  - No network / no AD reachability
    :unauthenticated - Network available, no Kerberos ticket
    :authenticating  - kinit in progress
    :authenticated   - Valid TGT, shares mounted
    :expired         - TGT expired, need re-auth
    :error           - Something went wrong

  The server orchestrates the full auth flow:
    1. Prompt for credentials (or pull from keychain)
    2. kinit via ex_krb5
    3. Look up user info via ex_open_directory
    4. Mount shares via ex_netfs
    5. Store credentials in keychain via ex_keychain
    6. Monitor ticket lifetime, renew or re-auth
  """
  use GenServer
  require Logger

  defstruct [
    :state,
    :principal,
    :realm,
    :error,
    :ticket_expires_at,
    :user_info,
    :mounts
  ]

  # --- Client API ---

  def start_link(_opts) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  def status, do: GenServer.call(__MODULE__, :status)

  def login(principal, password) do
    GenServer.call(__MODULE__, {:login, principal, password}, 30_000)
  end

  def login_keychain do
    GenServer.call(__MODULE__, :login_keychain, 30_000)
  end

  def logout do
    GenServer.call(__MODULE__, :logout)
  end

  # --- Callbacks ---

  @impl true
  def init(_) do
    state = %__MODULE__{
      state: :unauthenticated,
      mounts: []
    }

    # Check for existing valid tickets first, then fall back to keychain
    send(self(), :check_existing_tickets)
    {:ok, state}
  end

  @impl true
  def handle_call(:status, _from, state) do
    {:reply, safe_status(state), state}
  end

  def handle_call({:login, principal, password}, _from, state) do
    case do_login(principal, password) do
      {:ok, new_state} ->
        # Store in keychain for next time
        save_to_keychain(principal, password)
        notify_ui(:authenticated, new_state)
        {:reply, :ok, new_state}

      {:error, reason} ->
        err_state = %{state | state: :error, error: reason}
        notify_ui(:error, err_state)
        {:reply, {:error, reason}, err_state}
    end
  end

  def handle_call(:login_keychain, _from, state) do
    case load_from_keychain() do
      {:ok, principal, password} ->
        case do_login(principal, password) do
          {:ok, new_state} ->
            notify_ui(:authenticated, new_state)
            {:reply, :ok, new_state}

          {:error, reason} ->
            {:reply, {:error, reason}, %{state | state: :error, error: reason}}
        end

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call(:logout, _from, state) do
    # Unmount all shares
    Enum.each(state.mounts, fn mount_path ->
      ExNetfs.unmount(mount_path)
    end)

    # Destroy Kerberos tickets
    if state.principal, do: ExKrb5.destroy(state.principal)

    new_state = %__MODULE__{state: :unauthenticated, mounts: []}
    notify_ui(:unauthenticated, new_state)
    {:reply, :ok, new_state}
  end

  @impl true
  def handle_info(:check_existing_tickets, state) do
    case ExKrb5.list_credentials() do
      {:ok, [cred | _] = creds} when is_list(creds) ->
        # We have a valid ticket in the ccache — recover state from it
        Logger.info("Found existing Kerberos ticket, resuming session")

        principal = Map.get(cred, :client) || Map.get(cred, :principal)

        if principal do
          case resume_from_ticket(principal) do
            {:ok, new_state} ->
              notify_ui(:authenticated, new_state)
              {:noreply, new_state}

            {:error, reason} ->
              Logger.info("Could not resume from ticket: #{inspect(reason)}, trying keychain")
              send(self(), :try_keychain_login)
              {:noreply, state}
          end
        else
          Logger.info("Ticket found but no principal, trying keychain")
          send(self(), :try_keychain_login)
          {:noreply, state}
        end

      _ ->
        Logger.info("No existing tickets, trying keychain login")
        send(self(), :try_keychain_login)
        {:noreply, state}
    end
  end

  def handle_info(:try_keychain_login, state) do
    case load_from_keychain() do
      {:ok, principal, password} ->
        case do_login(principal, password) do
          {:ok, new_state} ->
            Logger.info("Auto-login succeeded for #{new_state.principal}")
            notify_ui(:authenticated, new_state)
            {:noreply, new_state}

          {:error, reason} ->
            Logger.info("Auto-login failed: #{inspect(reason)}")
            {:noreply, %{state | state: :unauthenticated}}
        end

      {:error, _} ->
        Logger.info("No stored credentials, waiting for manual login")
        {:noreply, state}
    end
  end

  def handle_info(:ticket_expired, state) do
    Logger.info("Kerberos ticket expired, attempting renewal")

    case load_from_keychain() do
      {:ok, principal, password} ->
        case do_login(principal, password) do
          {:ok, new_state} ->
            Logger.info("Ticket renewal succeeded")
            notify_ui(:authenticated, new_state)
            {:noreply, new_state}

          {:error, _} ->
            new_state = %{state | state: :expired}
            notify_ui(:expired, new_state)
            {:noreply, new_state}
        end

      _ ->
        new_state = %{state | state: :expired}
        notify_ui(:expired, new_state)
        {:noreply, new_state}
    end
  end

  # --- Private ---

  defp do_login(principal, password) do
    with {:ok, _cred} <- ExKrb5.kinit(principal, password),
         {:ok, ticket_info} <- ExKrb5.credential_info(principal),
         {:ok, user_info} <- lookup_user(principal),
         {:ok, mounts} <- mount_shares(user_info) do
      # Schedule ticket expiry check
      schedule_ticket_check(ticket_info)

      realm = principal |> String.split("@") |> List.last()

      {:ok,
       %__MODULE__{
         state: :authenticated,
         principal: principal,
         realm: realm,
         ticket_expires_at: get_expiry(ticket_info),
         user_info: user_info,
         mounts: mounts
       }}
    else
      {:error, reason} -> {:error, reason}
      :error -> {:error, :unknown}
      other -> {:error, "Unexpected: #{inspect(other)}"}
    end
  end

  # Resume from an existing valid ticket in the ccache — no kinit needed
  defp resume_from_ticket(principal) do
    with {:ok, ticket_info} <- ExKrb5.credential_info(principal),
         {:ok, user_info} <- lookup_user(principal) do
      schedule_ticket_check(ticket_info)

      realm = principal |> String.split("@") |> List.last()

      {:ok,
       %__MODULE__{
         state: :authenticated,
         principal: principal,
         realm: realm,
         ticket_expires_at: get_expiry(ticket_info),
         user_info: user_info,
         mounts: []
       }}
    end
  end

  defp lookup_user(principal) do
    username = principal |> String.split("@") |> hd()

    try do
      {:ok, node} = ExOpenDirectory.connect(:search)

      case ExOpenDirectory.find_user(node, username) do
        {:ok, record} ->
          case ExOpenDirectory.get_attributes(record, ["dsAttrTypeStandard:RealName", "dsAttrTypeStandard:EMailAddress"]) do
            {:ok, attrs} -> {:ok, attrs}
            _ -> {:ok, %{}}
          end

        _ ->
          {:ok, %{}}
      end
    rescue
      _ -> {:ok, %{}}
    end
  end

  defp mount_shares(_user_info) do
    # TODO: Read share config from user_info AD attributes or config file
    # For now, return empty list - shares configured in Auther.MountManager
    {:ok, []}
  end

  defp save_to_keychain(principal, password) do
    case ExKeychain.exists?("Auther", principal) do
      {:ok, true} -> ExKeychain.update("Auther", principal, password)
      _ -> ExKeychain.set("Auther", principal, password)
    end
  end

  defp load_from_keychain do
    case ExKeychain.list("Auther") do
      {:ok, [%{account: principal} | _]} ->
        case ExKeychain.get("Auther", principal) do
          {:ok, password} -> {:ok, principal, password}
          err -> err
        end

      _ ->
        {:error, :no_stored_credentials}
    end
  end

  defp schedule_ticket_check(ticket_info) do
    expires = get_expiry(ticket_info)

    if expires do
      # Check 5 minutes before expiry
      ms_until = max(DateTime.diff(expires, DateTime.utc_now(), :millisecond) - 300_000, 5_000)
      Process.send_after(self(), :ticket_expired, ms_until)
    end
  end

  defp get_expiry(cred_info) when is_map(cred_info) do
    case Map.get(cred_info, :time_remaining) do
      seconds when is_integer(seconds) and seconds > 0 ->
        DateTime.add(DateTime.utc_now(), seconds, :second)

      _ ->
        nil
    end
  end

  defp get_expiry(_), do: nil

  defp notify_ui(event, state) do
    # Send state update to the menu bar scene
    if Process.whereis(Auther.MenuScene) do
      send(Auther.MenuScene, {:auth_state_changed, event, safe_status(state)})
    end
  end

  defp safe_status(%__MODULE__{} = state) do
    %{
      state: state.state,
      principal: state.principal,
      realm: state.realm,
      error: state.error,
      ticket_expires_at: state.ticket_expires_at,
      user_info: state.user_info,
      mounts: state.mounts || []
    }
  end
end
