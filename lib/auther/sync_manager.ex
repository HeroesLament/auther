defmodule Auther.SyncManager do
  @moduledoc """
  Syncs Active Directory user attributes to the local macOS account.

  Direction: AD (source of truth) → local Mac account (target).

  Follows the NoMAD model:
    - Password sync: keeps local password in lockstep with AD
    - Admin gating: promote/demote local admin based on AD group membership
    - Attribute sync: display name, email, etc.
    - AD groups are queried via LDAP and stored in state for share gating
    - AD groups are NOT mirrored to local macOS groups

  AD attributes are fetched via `ldapsearch` with GSSAPI (Kerberos) auth,
  since unbound Macs cannot see AD records through OpenDirectory.

  ## Usage

      Auther.SyncManager.preview()
      Auther.SyncManager.sync_now()
      Auther.SyncManager.enable(admin_groups: ["SYSADMIN", "HELPADMIN"])
      Auther.SyncManager.ad_groups()
      Auther.SyncManager.disable()
  """
  use GenServer
  require Logger

  @default_interval :timer.minutes(15)

  @default_opts %{
    sync_password: true,
    sync_admin: true,
    sync_realname: true,
    sync_shell: false,
    sync_home: false,
    sync_email: true,
    admin_groups: [],
    interval: @default_interval
  }

  # LDAP attr → local DS attribute mapping
  # left side: AD LDAP attribute name
  # right side: local dscl attribute name
  @ldap_to_local %{
    "displayName" => "RealName",
    "mail" => "EMailAddress",
    "loginShell" => "UserShell",
    "unixHomeDirectory" => "NFSHomeDirectory"
  }

  # LDAP attributes to always fetch
  @ldap_attrs ["displayName", "mail", "loginShell", "unixHomeDirectory", "memberOf"]

  defstruct [
    :enabled,
    :timer_ref,
    :opts,
    :last_sync,
    :last_result,
    :ad_groups
  ]

  # --- Client API ---

  def start_link(_opts) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  @doc "Preview what a sync would change without making any modifications."
  def preview do
    GenServer.call(__MODULE__, :preview, 60_000)
  end

  @doc """
  Human-readable dry run showing exactly what sync_now would do.
  """
  def dry_run do
    case preview() do
      {:ok, diff} ->
        IO.puts("\n=== Auther Sync Dry Run ===")
        IO.puts("Principal: #{diff.principal}")
        IO.puts("AD Groups: #{length(diff.ad_groups)} found\n")

        if diff.attributes == [] do
          IO.puts("Attributes: all in sync")
        else
          IO.puts("Attributes to sync:")
          Enum.each(diff.attributes, fn %{attribute: attr, ad_value: ad, local_value: local} ->
            local_str = if local == [] or local == nil, do: "(empty)", else: inspect(local)
            IO.puts("  #{attr}: #{local_str} → #{inspect(ad)}")
          end)
        end

        IO.puts("")
        case diff.admin.action do
          :no_change -> IO.puts("Admin: #{diff.admin.reason}")
          :promote -> IO.puts("Admin: WILL PROMOTE to admin (#{diff.admin.reason})")
          :demote -> IO.puts("Admin: WILL DEMOTE from admin (#{diff.admin.reason})")
        end

        case diff.password.action do
          :no_change -> IO.puts("Password: #{diff.password.reason}")
          :sync -> IO.puts("Password: WILL SYNC — #{diff.password.reason}")
          :unavailable -> IO.puts("Password: #{diff.password.reason}")
        end

        IO.puts("===========================\n")
        :ok

      {:error, reason} ->
        IO.puts("Dry run failed: #{inspect(reason)}")
        {:error, reason}
    end
  end

  @doc "Run a one-shot sync right now."
  def sync_now do
    GenServer.call(__MODULE__, :sync_now, 60_000)
  end

  @doc """
  Enable periodic syncing.

  ## Options

    * `:sync_password` - sync AD password to local account (default: true)
    * `:sync_admin` - promote/demote local admin based on AD groups (default: true)
    * `:sync_realname` - sync display name (default: true)
    * `:sync_shell` - sync login shell (default: false)
    * `:sync_home` - sync home directory path (default: false)
    * `:sync_email` - sync email address (default: true)
    * `:admin_groups` - list of AD group CNs that grant local admin (default: [])
    * `:interval` - sync interval in ms (default: 15 minutes)
  """
  def enable(opts \\ []) do
    GenServer.call(__MODULE__, {:enable, opts})
  end

  @doc "Disable periodic syncing."
  def disable do
    GenServer.call(__MODULE__, :disable)
  end

  @doc "Get current sync status."
  def status do
    GenServer.call(__MODULE__, :status)
  end

  @doc "Get the user's current AD group memberships (CN names)."
  def ad_groups do
    GenServer.call(__MODULE__, :ad_groups)
  end

  # --- Callbacks ---

  @impl true
  def init(_) do
    {:ok,
     %__MODULE__{
       enabled: false,
       opts: @default_opts,
       last_sync: nil,
       last_result: nil,
       ad_groups: []
     }}
  end

  @impl true
  def handle_call(:preview, _from, state) do
    result = build_diff(state.opts)
    {:reply, result, state}
  end

  def handle_call(:sync_now, _from, state) do
    case do_sync(state.opts) do
      {:ok, results, ad_groups} ->
        {:reply, {:ok, results},
         %{state | last_sync: DateTime.utc_now(), last_result: {:ok, results}, ad_groups: ad_groups}}

      {:error, reason} ->
        {:reply, {:error, reason},
         %{state | last_sync: DateTime.utc_now(), last_result: {:error, reason}}}
    end
  end

  def handle_call({:enable, opts}, _from, state) do
    merged = Map.merge(@default_opts, Map.new(opts))

    if state.timer_ref, do: Process.cancel_timer(state.timer_ref)
    ref = schedule_sync(merged.interval)

    Logger.info("SyncManager enabled, interval: #{merged.interval}ms, admin_groups: #{inspect(merged.admin_groups)}")

    {:reply, :ok, %{state | enabled: true, opts: merged, timer_ref: ref}}
  end

  def handle_call(:disable, _from, state) do
    if state.timer_ref, do: Process.cancel_timer(state.timer_ref)
    Logger.info("SyncManager disabled")
    {:reply, :ok, %{state | enabled: false, timer_ref: nil}}
  end

  def handle_call(:status, _from, state) do
    {:reply,
     %{
       enabled: state.enabled,
       opts: state.opts,
       last_sync: state.last_sync,
       last_result: state.last_result,
       ad_groups: state.ad_groups
     }, state}
  end

  def handle_call(:ad_groups, _from, state) do
    {:reply, state.ad_groups, state}
  end

  @impl true
  def handle_info(:periodic_sync, state) do
    if state.enabled do
      Logger.info("Running periodic sync")

      case do_sync(state.opts) do
        {:ok, results, ad_groups} ->
          ref = schedule_sync(state.opts.interval)
          {:noreply,
           %{state | last_sync: DateTime.utc_now(), last_result: {:ok, results},
             ad_groups: ad_groups, timer_ref: ref}}

        {:error, _reason} ->
          ref = schedule_sync(state.opts.interval)
          {:noreply, %{state | timer_ref: ref}}
      end
    else
      {:noreply, state}
    end
  end

  # --- Private: Diff / Preview ---

  defp build_diff(opts) do
    with {:ok, principal} <- get_principal(),
         {:ok, ad_record} <- ldap_query_user(principal),
         {:ok, local_attrs} <- fetch_local_attributes(principal) do
      username = principal |> String.split("@") |> hd()

      # Attribute diffs (LDAP → local)
      attr_diffs =
        Enum.flat_map(@ldap_to_local, fn {ldap_attr, local_attr} ->
          ad_val = Map.get(ad_record, ldap_attr)
          local_val = get_attr(local_attrs, "dsAttrTypeStandard:#{local_attr}")

          # Normalize for comparison: local returns list, AD returns string
          local_str = case local_val do
            [v | _] -> v
            nil -> nil
            v -> v
          end

          if ad_val != nil and ad_val != "" and ad_val != local_str do
            [%{attribute: local_attr, ad_value: ad_val, local_value: local_str}]
          else
            []
          end
        end)

      # AD groups from memberOf DNs → CN names
      ad_groups =
        ad_record
        |> Map.get("memberOf", [])
        |> Enum.map(&cn_from_dn/1)
        |> Enum.reject(&is_nil/1)

      # Admin status check
      admin_diff = check_admin_status(username, ad_groups, opts.admin_groups)

      # Password check
      password_diff = check_password_sync(principal)

      {:ok,
       %{
         principal: principal,
         username: username,
         attributes: attr_diffs,
         admin: admin_diff,
         password: password_diff,
         ad_groups: ad_groups
       }}
    end
  end

  # Extract CN from a DN like "CN=SYSADMIN,OU=Contacts,DC=ad,DC=aptalaska,DC=com"
  defp cn_from_dn(dn) when is_binary(dn) do
    case Regex.run(~r/^CN=([^,]+)/i, dn) do
      [_, cn] -> cn
      _ -> nil
    end
  end

  defp cn_from_dn(_), do: nil

  defp check_admin_status(username, ad_groups, admin_groups) do
    is_local_admin = local_admin?(username)

    should_be_admin =
      if admin_groups == [] do
        nil
      else
        Enum.any?(admin_groups, fn group -> group in ad_groups end)
      end

    cond do
      should_be_admin == nil ->
        %{action: :no_change, reason: "No admin_groups configured", is_admin: is_local_admin}

      # Safety: never demote if we got zero AD groups — likely means LDAP failed
      not should_be_admin and is_local_admin and ad_groups == [] ->
        %{action: :no_change, reason: "Skipping demote (AD groups empty, possible LDAP failure)", is_admin: is_local_admin}

      should_be_admin and not is_local_admin ->
        %{action: :promote, reason: "Member of #{inspect(matching_groups(ad_groups, admin_groups))}", is_admin: is_local_admin}

      not should_be_admin and is_local_admin ->
        %{action: :demote, reason: "Not member of any configured admin group", is_admin: is_local_admin}

      true ->
        %{action: :no_change, reason: "Already #{if is_local_admin, do: "admin", else: "standard"}", is_admin: is_local_admin}
    end
  end

  defp matching_groups(ad_groups, admin_groups) do
    Enum.filter(admin_groups, fn g -> g in ad_groups end)
  end

  defp check_password_sync(principal) do
    username = principal |> String.split("@") |> hd()

    ad_password = case ExKeychain.get("Auther", principal) do
      {:ok, pw} -> pw
      _ -> nil
    end

    cond do
      ad_password == nil ->
        %{action: :unavailable, reason: "No keychain password stored"}

      local_password_matches?(username, ad_password) ->
        %{action: :no_change, reason: "Local password already matches AD"}

      true ->
        %{action: :sync, reason: "Local and AD passwords differ (will prompt for local password)"}
    end
  end

  # --- Private: LDAP query ---

  @doc false
  defp ldap_query_user(principal) do
    username = principal |> String.split("@") |> hd()
    realm = principal |> String.split("@") |> List.last()
    domain = String.downcase(realm)
    base_dn = domain |> String.split(".") |> Enum.map_join(",", &"DC=#{&1}")

    case discover_dcs(domain) do
      {:ok, dcs} ->
        try_dcs(dcs, base_dn, username)

      {:error, reason} ->
        {:error, {:dc_discovery_failed, reason}}
    end
  end

  defp discover_dcs(domain) do
    case System.cmd("dig", ["+short", "_ldap._tcp.#{domain}", "SRV"], stderr_to_stdout: true) do
      {output, 0} ->
        case parse_srv_records(output) do
          [] -> {:error, :no_srv_records}
          dcs -> {:ok, dcs}
        end

      {output, _} ->
        {:error, {:dig_failed, output}}
    end
  end

  # Try each DC in order until one returns a valid LDAP result
  defp try_dcs([], _base_dn, _username) do
    {:error, :all_dcs_failed}
  end

  defp try_dcs([dc | rest], base_dn, username) do
    case ldap_search(dc, base_dn, username) do
      {:ok, record} ->
        Logger.debug("LDAP query succeeded against #{dc}")
        {:ok, record}

      {:error, _reason} ->
        Logger.debug("LDAP query failed against #{dc}, trying next DC")
        try_dcs(rest, base_dn, username)
    end
  end

  defp parse_srv_records(output) do
    output
    |> String.split("\n", trim: true)
    |> Enum.map(fn line ->
      case String.split(line) do
        [_priority, _weight, _port, host] ->
          String.trim_trailing(host, ".")
        _ ->
          nil
      end
    end)
    |> Enum.reject(&is_nil/1)
  end

  defp ldap_search(dc, base_dn, username) do
    args = [
      "-LLL", "-Y", "GSSAPI",
      "-H", "ldap://#{dc}",
      "-b", base_dn,
      "-o", "nettimeout=5",
      "(sAMAccountName=#{username})"
      | @ldap_attrs
    ]

    task = Task.async(fn ->
      System.cmd("ldapsearch", args, stderr_to_stdout: true, env: [])
    end)

    case Task.yield(task, 8_000) || Task.shutdown(task, :brutal_kill) do
      {:ok, {output, 0}} ->
        record = parse_ldif(output)

        if map_size(record) > 0 do
          {:ok, record}
        else
          {:error, :user_not_found_in_ldap}
        end

      {:ok, {output, code}} ->
        {:error, {:ldapsearch_failed, code, String.slice(output, 0..200)}}

      nil ->
        {:error, {:timeout, dc}}
    end
  end

  # Parse LDIF output into a map. Multi-valued attrs (memberOf) become lists.
  defp parse_ldif(output) do
    output
    |> unfold_ldif()
    |> String.split("\n", trim: true)
    |> Enum.reduce(%{}, fn line, acc ->
      case String.split(line, ": ", parts: 2) do
        [key, value] when key != "" and key != "#" ->
          # Skip SASL info lines and comments
          if String.starts_with?(key, "SASL") or String.starts_with?(key, "#") do
            acc
          else
            case Map.get(acc, key) do
              nil -> Map.put(acc, key, value)
              existing when is_list(existing) -> Map.put(acc, key, existing ++ [value])
              existing -> Map.put(acc, key, [existing, value])
            end
          end

        _ ->
          acc
      end
    end)
    |> normalize_member_of()
  end

  # LDIF continuation lines start with a single space
  defp unfold_ldif(text) do
    text
    |> String.replace(~r/\r?\n /, "")
  end

  # Ensure memberOf is always a list
  defp normalize_member_of(record) do
    case Map.get(record, "memberOf") do
      nil -> Map.put(record, "memberOf", [])
      v when is_binary(v) -> Map.put(record, "memberOf", [v])
      _ -> record
    end
  end

  # --- Private: Sync ---

  defp do_sync(opts) do
    case build_diff(opts) do
      {:ok, diff} ->
        results = []

        results =
          if opts.sync_realname do
            results ++ apply_attr_changes(diff, "RealName")
          else
            results
          end

        results =
          if opts.sync_email do
            results ++ apply_attr_changes(diff, "EMailAddress")
          else
            results
          end

        results =
          if opts.sync_shell do
            results ++ apply_attr_changes(diff, "UserShell")
          else
            results
          end

        results =
          if opts.sync_home do
            results ++ apply_attr_changes(diff, "NFSHomeDirectory")
          else
            results
          end

        results =
          if opts.sync_admin do
            results ++ apply_admin_change(diff)
          else
            results
          end

        results =
          if opts.sync_password do
            results ++ sync_password(diff.principal, diff.username)
          else
            results
          end

        {:ok, results, diff.ad_groups}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp apply_attr_changes(diff, attr_name) do
    case Enum.find(diff.attributes, &(&1.attribute == attr_name)) do
      nil ->
        []

      %{ad_value: new_val} ->
        case dscl_write(diff.username, attr_name, new_val) do
          :ok ->
            Logger.info("Synced #{attr_name}: #{inspect(new_val)}")
            [{:synced, attr_name, new_val}]

          {:error, reason} ->
            Logger.warning("Failed to sync #{attr_name}: #{inspect(reason)}")
            [{:failed, attr_name, reason}]
        end
    end
  end

  defp apply_admin_change(diff) do
    case diff.admin.action do
      :promote ->
        case dscl_group_add("admin", diff.username) do
          :ok ->
            Logger.info("Promoted #{diff.username} to local admin")
            [{:synced, :admin, :promoted}]

          {:error, reason} ->
            Logger.warning("Failed to promote to admin: #{inspect(reason)}")
            [{:failed, :admin, reason}]
        end

      :demote ->
        case dscl_group_remove("admin", diff.username) do
          :ok ->
            Logger.info("Demoted #{diff.username} from local admin")
            [{:synced, :admin, :demoted}]

          {:error, reason} ->
            Logger.warning("Failed to demote from admin: #{inspect(reason)}")
            [{:failed, :admin, reason}]
        end

      _ ->
        []
    end
  end

  defp sync_password(principal, username) do
    # Password sync strategy for SecureToken Macs:
    #
    # 1. Check if AD password (from keychain) already matches local password
    #    via `dscl . -authonly`. If so, nothing to do.
    # 2. If they differ, try changing with the previous AD password
    #    (which should be the old local password if they were in sync).
    # 3. If that fails (first sync, or passwords were never in sync),
    #    pop a dialog asking the user for their current local password.
    # 4. Use the local password to change via `dscl . -passwd`.

    ad_password = case ExKeychain.get("Auther", principal) do
      {:ok, pw} -> pw
      _ -> nil
    end

    if ad_password == nil do
      Logger.warning("No keychain password for #{principal}, skipping password sync")
      []
    else
      # Check if AD password already matches local
      case local_password_matches?(username, ad_password) do
        true ->
          # Already in sync — update prev reference
          ExKeychain.set("Auther:prev", principal, ad_password)
          Logger.info("Local password already matches AD for #{username}")
          []

        false ->
          # Passwords differ — try to sync
          do_password_change(principal, username, ad_password)
      end
    end
  end

  defp do_password_change(principal, username, ad_password) do
    # First try: use previous AD password as the old local password
    previous = case ExKeychain.get("Auther:prev", principal) do
      {:ok, pw} -> pw
      _ -> nil
    end

    result =
      if previous != nil and previous != ad_password do
        change_local_password(username, previous, ad_password)
      else
        {:error, :no_previous}
      end

    case result do
      :ok ->
        ExKeychain.set("Auther:prev", principal, ad_password)
        Logger.info("Local password synced using previous AD password for #{username}")
        [{:synced, :password, "(updated)"}]

      {:error, _} ->
        # Previous password didn't work — prompt the user
        Logger.info("Prompting user for current local password")

        case prompt_local_password(username) do
          {:ok, local_pass} ->
            case change_local_password(username, local_pass, ad_password) do
              :ok ->
                ExKeychain.set("Auther:prev", principal, ad_password)
                Logger.info("Local password synced via user prompt for #{username}")
                [{:synced, :password, "(updated via prompt)"}]

              {:error, reason} ->
                Logger.warning("Password sync failed after prompt: #{inspect(reason)}")
                [{:failed, :password, reason}]
            end

          {:error, :cancelled} ->
            Logger.info("User cancelled password sync prompt")
            [{:skipped, :password, "User cancelled"}]

          {:error, :wrong_password} ->
            Logger.warning("User entered wrong local password")
            [{:failed, :password, "Wrong local password entered"}]

          {:error, reason} ->
            Logger.warning("Password prompt failed: #{inspect(reason)}")
            [{:failed, :password, reason}]
        end
    end
  end

  defp local_password_matches?(username, password) do
    case System.cmd("dscl", [".", "-authonly", username, password], stderr_to_stdout: true) do
      {_, 0} -> true
      _ -> false
    end
  end

  defp change_local_password(username, old_password, new_password) do
    case System.cmd("dscl", [".", "-passwd", "/Users/#{username}", old_password, new_password],
           stderr_to_stdout: true
         ) do
      {_, 0} -> :ok
      {output, _} -> {:error, String.trim(output)}
    end
  end

  defp prompt_local_password(username) do
    # Pop a native macOS dialog asking for the current local password
    script = ~s(display dialog "Auther needs your current Mac login password to sync it with your Active Directory password.\\n\\nUser: #{username}" default answer "" with hidden answer with title "Auther Password Sync" buttons {"Cancel", "Sync Password"} default button "Sync Password" with icon caution)

    # Run as the actual user if we're root
    {args, opts} =
      if System.get_env("USER") == "root" or System.get_env("SUDO_USER") != nil do
        target_user = System.get_env("SUDO_USER") || username
        {["sudo", ["-u", target_user, "osascript", "-e", script]], [stderr_to_stdout: true]}
      else
        {["osascript", ["-e", script]], [stderr_to_stdout: true]}
      end

    case System.cmd(hd(args), tl(args) |> hd(), opts) do
      {output, 0} ->
        # Parse: "button returned:Sync Password, text returned:thepassword"
        case Regex.run(~r/text returned:(.*)$/, output) do
          [_, password] ->
            password = String.trim(password)

            # Verify it's actually correct before using it
            if local_password_matches?(username, password) do
              {:ok, password}
            else
              {:error, :wrong_password}
            end

          _ ->
            {:error, :parse_failed}
        end

      {_, _} ->
        {:error, :cancelled}
    end
  end

  # --- Private: Local attribute fetching (still via OD) ---

  defp get_principal do
    case Auther.AuthServer.status() do
      %{state: :authenticated, principal: p} when is_binary(p) -> {:ok, p}
      _ -> {:error, :not_authenticated}
    end
  end

  defp fetch_local_attributes(principal) do
    username = principal |> String.split("@") |> hd()

    try do
      {:ok, node} = ExOpenDirectory.connect(:local)

      local_attr_keys =
        Enum.map(Map.values(@ldap_to_local), &"dsAttrTypeStandard:#{&1}")

      case ExOpenDirectory.find_user(node, username) do
        {:ok, record} ->
          ExOpenDirectory.get_attributes(record, local_attr_keys)

        {:error, reason} ->
          {:error, {:local_lookup_failed, reason}}
      end
    rescue
      e -> {:error, {:local_exception, Exception.message(e)}}
    end
  end

  defp local_admin?(username) do
    case System.cmd("dseditgroup", ["-o", "checkmember", "-m", username, "admin"],
           stderr_to_stdout: true
         ) do
      {output, 0} -> String.contains?(output, "yes")
      _ -> false
    end
  end

  # --- Private: dscl write operations (require root) ---

  defp dscl_write(username, attribute, value) do
    val = if is_list(value), do: hd(value), else: to_string(value)

    case System.cmd("dscl", [".", "-create", "/Users/#{username}", attribute, val],
           stderr_to_stdout: true
         ) do
      {_, 0} -> :ok
      {output, _} -> {:error, String.trim(output)}
    end
  end

  defp dscl_group_add(group, username) do
    case System.cmd("dseditgroup", ["-o", "edit", "-a", username, "-t", "user", group],
           stderr_to_stdout: true
         ) do
      {_, 0} -> :ok
      {output, _} -> {:error, String.trim(output)}
    end
  end

  defp dscl_group_remove(group, username) do
    case System.cmd("dseditgroup", ["-o", "edit", "-d", username, "-t", "user", group],
           stderr_to_stdout: true
         ) do
      {_, 0} -> :ok
      {output, _} -> {:error, String.trim(output)}
    end
  end

  defp get_attr(attrs, key) when is_list(attrs) do
    case List.keyfind(attrs, key, 0) do
      {_, values} -> values
      nil -> nil
    end
  end

  defp get_attr(_, _), do: nil

  # --- Private: scheduling ---

  defp schedule_sync(interval) do
    Process.send_after(self(), :periodic_sync, interval)
  end
end
