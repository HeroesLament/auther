defmodule Auther.MenuScene do
  @moduledoc """
  Menu bar UI scene driven by MguiEx.
  Shows Kerberos auth status, login prompt, share mounts.
  """
  use MguiEx.Scene
  require Logger

  @impl true
  def init(_opts) do
    Logger.info("MenuScene: init")

    %{
      auth_state: :unauthenticated,
      principal: nil,
      realm: nil,
      error: nil,
      mounts: [],
      ticket_expires_at: nil,
      tick_ref: nil,
      username_input: "",
      password_input: "",
      show_login: false,
      logging_in: false
    }
  end

  # --- Status bar icon/title ---

  @impl true
  def status_bar(state) do
    import MguiEx.View

    menu = [
      menu_item("About Auther", id: "menu-about", icon: "info.circle"),
      menu_divider(),
      menu_item("Quit Auther", id: "menu-quit", shortcut: "cmd+q")
    ]

    case state.auth_state do
      :authenticated ->
        [title: "", icon: "lock.fill", menu: menu]

      :expired ->
        [title: "", icon: "lock.trianglebadge.exclamationmark", menu: menu]

      :error ->
        [title: "", icon: "lock.slash", menu: menu]

      _ ->
        [title: "", icon: "lock.open", menu: menu]
    end
  end

  # --- Event handlers ---

  @impl true

  def handle_event("btn-signin-prompt", "tap", state) do
    Logger.info("MenuScene: Sign In prompt clicked")
    %{state | show_login: true, error: nil}
  end

  def handle_event("btn-cancel", "tap", state) do
    Logger.info("MenuScene: Cancel clicked")
    %{state | show_login: false, error: nil, username_input: "", password_input: ""}
  end

  def handle_event("btn-signin", "tap", state) do
    Logger.info("MenuScene: Sign In clicked, username=#{inspect(state.username_input)}")
    do_login(state)
  end

  # Submit from password field also triggers login
  def handle_event("tf-pass", "submit:" <> _value, state) do
    Logger.info("MenuScene: Password submitted, triggering login")
    do_login(state)
  end

  def handle_event("tf-user", "change:" <> value, state) do
    Logger.debug("MenuScene: username changed to #{inspect(value)}")
    %{state | username_input: value}
  end

  def handle_event("tf-pass", "change:" <> value, state) do
    Logger.debug("MenuScene: password changed (#{String.length(value)} chars)")
    %{state | password_input: value}
  end

  def handle_event("btn-logout", "tap", state) do
    Logger.info("MenuScene: Logout clicked")
    Auther.AuthServer.logout()
    state
  end

  def handle_event("btn-reauth", "tap", state) do
    Logger.info("MenuScene: Re-authenticate clicked")
    %{state | show_login: true, error: nil}
  end

  def handle_event("btn-mount", "tap", state) do
    Logger.info("MenuScene: Mount Shares clicked")
    Auther.MountManager.mount_all()
    state
  end

  def handle_event("menu-about", "menu:tap", state) do
    Logger.info("MenuScene: About clicked")
    open_about_window()
    state
  end

  def handle_event("btn-about", "tap", state) do
    Logger.info("MenuScene: About clicked")
    open_about_window()
    state
  end

  def handle_event("btn-about-close", "tap", state) do
    MguiEx.SwiftPort.close_window("about")
    state
  end

  def handle_event("about", "window:closed", state) do
    # Window was closed via the title bar X button — nothing to clean up
    state
  end

  def handle_event("btn-about-back", "tap", state) do
    %{state | show_about: false}
  end

  def handle_event("menu-quit", "menu:tap", _state) do
    Logger.info("MenuScene: Quit from menu")
    System.stop(0)
    %{}
  end

  def handle_event(id, event, state) do
    Logger.info("MenuScene: unhandled event id=#{inspect(id)} event=#{inspect(event)}")
    state
  end

  # --- Incoming messages from AuthServer ---

  @impl true
  def handle_info({:auth_state_changed, event, auth_data}, state) do
    Logger.info("MenuScene: auth_state_changed to #{inspect(event)}")

    # Cancel any existing tick timer
    if state.tick_ref, do: Process.cancel_timer(state.tick_ref)

    # Start a tick timer if authenticated with an expiry
    tick_ref =
      if event == :authenticated and auth_data[:ticket_expires_at] do
        schedule_tick()
      else
        nil
      end

    {:noreply,
     %{state |
       auth_state: event,
       principal: auth_data[:principal],
       realm: auth_data[:realm],
       error: auth_data[:error],
       mounts: auth_data[:mounts] || [],
       ticket_expires_at: auth_data[:ticket_expires_at],
       tick_ref: tick_ref,
       logging_in: false,
       show_login: false
     }}
  end

  def handle_info({:login_failed, reason}, state) do
    Logger.info("MenuScene: login_failed reason=#{inspect(reason)}")
    {:noreply, %{state | logging_in: false, error: to_string(reason)}}
  end

  def handle_info(:tick, state) do
    # Re-render to update the countdown, then schedule next tick
    tick_ref =
      if state.auth_state == :authenticated and state.ticket_expires_at do
        schedule_tick()
      else
        nil
      end

    {:noreply, %{state | tick_ref: tick_ref}}
  end

  def handle_info(msg, state) do
    Logger.debug("MenuScene: unhandled info #{inspect(msg)}")
    {:noreply, state}
  end

  # Tick every 60s normally, every 1s in the last 5 minutes
  defp schedule_tick do
    Process.send_after(self(), :tick, :timer.seconds(60))
  end

  # --- Render ---

  @impl true
  def render(state) do
    Logger.info("MenuScene: rendering main view (auth=#{state.auth_state})")
    import MguiEx.View

    children =
      [render_header(state)] ++
      [divider()] ++
      render_body(state) ++
      render_error(state) ++
      [divider()] ++
      [render_footer()]

    vstack([spacing: 10], List.flatten(children))
    |> pad(16)
    |> frame(minWidth: 260)
  end

  # --- About window ---

  defp open_about_window do
    import MguiEx.View

    tree =
      vstack([spacing: 12, alignment: "center"], [
        image("shield.checkered")
        |> font([fontSize: 40])
        |> fg("accentColor"),

        text("Auther")
        |> font([fontName: "title2", fontWeight: "bold"]),

        text("v#{version()}")
        |> font([fontName: "callout"])
        |> fg("secondary"),

        divider(),

        vstack([spacing: 4, alignment: "center"], [
          text("LDAP and Kerberos authentication for macOS")
          |> font([fontName: "caption"])
          |> fg("secondary"),

          text("Built with Elixir, Rust & SwiftUI")
          |> font([fontName: "caption"])
          |> fg("secondary")
        ]),

        divider(),

        button("Close", id: "btn-about-close")
      ])
      |> pad(20)

    MguiEx.SwiftPort.open_window("about", tree, title: "About Auther", width: 280, height: 260)
  end

  # --- Header: status icon + realm/status text ---

  defp render_header(state) do
    import MguiEx.View

    hstack([spacing: 8, alignment: "center"], [
      image(status_sf_icon(state.auth_state))
      |> fg(status_color(state.auth_state))
      |> font([fontName: "title3"]),

      vstack([spacing: 2, alignment: "leading"], [
        text(status_title(state))
        |> font([fontName: "headline"]),

        text(status_subtitle(state))
        |> font([fontName: "caption"])
        |> fg("secondary")
      ])
    ])
  end

  # --- Body: login form / authenticated view / expired view ---

  defp render_body(%{auth_state: :authenticated} = state) do
    import MguiEx.View

    ticket_row =
      case format_time_remaining(state.ticket_expires_at) do
        nil ->
          []

        {label, color} ->
          [
            hstack([spacing: 6], [
              image("ticket") |> fg(color) |> font([fontName: "caption"]),
              text(label) |> font([fontName: "callout"]) |> fg(color)
            ])
          ]
      end

    mount_section =
      if state.mounts != [] do
        mount_labels =
          Enum.with_index(state.mounts, fn mount_path, i ->
            label(mount_path, "externaldrive.connected.to.line.below", id: "lbl-mount-#{i}")
            |> font([fontName: "caption"])
            |> fg("secondary")
          end)

        [
          section([header: "Network Shares"], mount_labels)
        ]
      else
        []
      end

    action_buttons = [
      hstack([spacing: 8], [
        spacer(),
        button("Sign Out", id: "btn-logout")
        |> fg("red")
      ])
    ]

    ticket_row ++ mount_section ++ action_buttons
  end

  defp render_body(%{auth_state: :expired}) do
    import MguiEx.View

    [
      hstack([spacing: 6], [
        image("exclamationmark.triangle.fill") |> fg("orange"),
        text("Kerberos ticket expired") |> font([fontName: "callout"])
      ]),
      button("Re-authenticate", id: "btn-reauth")
    ]
  end

  defp render_body(%{show_login: true} = state) do
    render_login_form(state)
  end

  defp render_body(_state) do
    import MguiEx.View

    [
      button("Sign In...", id: "btn-signin-prompt")
    ]
  end

  # --- Login form ---

  defp render_login_form(state) do
    import MguiEx.View

    login_or_spinner =
      if state.logging_in do
        [
          hstack([spacing: 8], [
            progress_view(),
            text("Authenticating...") |> font([fontName: "callout"]) |> fg("secondary")
          ])
        ]
      else
        [
          hstack([spacing: 8], [
            button("Cancel", id: "btn-cancel"),
            spacer(),
            button("Sign In", id: "btn-signin")
          ])
        ]
      end

    [
      text_field("username", id: "tf-user", text: state.username_input),
      secure_field("password", id: "tf-pass", text: state.password_input)
    ] ++ login_or_spinner
  end

  # --- Error banner ---

  defp render_error(%{error: err}) when is_binary(err) and err != "" do
    import MguiEx.View

    [
      hstack([spacing: 4], [
        image("xmark.circle.fill") |> fg("red") |> font([fontName: "caption"]),
        text(err) |> fg("red") |> font([fontName: "caption"])
      ])
    ]
  end

  defp render_error(_), do: []

  # --- Footer ---

  defp render_footer do
    import MguiEx.View

    hstack([spacing: 4], [
      button_with([id: "btn-about"], [
        hstack([spacing: 4], [
          image("info.circle") |> fg("secondary:0.6") |> font([fontName: "caption2"]),
          text("Auther v#{version()}")
          |> font([fontName: "caption2"])
          |> fg("secondary:0.6")
        ])
      ]),
      spacer()
    ])
  end

  # --- Login action ---

  defp do_login(%{username_input: u} = state) when u == "" do
    %{state | error: "Enter a username"}
  end

  defp do_login(state) do
    principal = state.username_input

    principal =
      if String.contains?(principal, "@") do
        principal
      else
        "#{principal}@#{default_realm()}"
      end

    Logger.info("MenuScene: attempting login as #{principal}")

    # Kick off async login so we don't block the scene GenServer
    scene_pid = self()

    Task.start(fn ->
      case Auther.AuthServer.login(principal, state.password_input) do
        :ok -> :ok  # AuthServer will send :auth_state_changed
        {:error, reason} -> send(scene_pid, {:login_failed, reason})
      end
    end)

    %{state | logging_in: true, error: nil}
  end

  # --- Helpers ---

  defp format_time_remaining(nil), do: nil

  defp format_time_remaining(expires_at) do
    now = DateTime.utc_now()
    seconds = DateTime.diff(expires_at, now)

    cond do
      seconds <= 0 ->
        {"Ticket expired", "red"}

      seconds < 60 ->
        {"#{seconds}s remaining", "red"}

      seconds < 300 ->
        mins = div(seconds, 60)
        {"#{mins}m remaining", "orange"}

      seconds < 3600 ->
        mins = div(seconds, 60)
        {"#{mins}m remaining", "secondary"}

      true ->
        hours = div(seconds, 3600)
        mins = div(rem(seconds, 3600), 60)

        label =
          if mins > 0,
            do: "#{hours}h #{mins}m remaining",
            else: "#{hours}h remaining"

        {"#{label}", "secondary"}
    end
  end

  defp status_sf_icon(:authenticated), do: "checkmark.shield.fill"
  defp status_sf_icon(:expired), do: "exclamationmark.shield"
  defp status_sf_icon(:error), do: "xmark.shield"
  defp status_sf_icon(:authenticating), do: "lock.rotation"
  defp status_sf_icon(_), do: "shield"

  defp status_color(:authenticated), do: "green"
  defp status_color(:expired), do: "orange"
  defp status_color(:error), do: "red"
  defp status_color(_), do: "secondary"

  defp status_title(%{auth_state: :authenticated, realm: realm}) when is_binary(realm), do: realm
  defp status_title(%{auth_state: :expired}), do: "Ticket Expired"
  defp status_title(%{auth_state: :error}), do: "Error"
  defp status_title(%{auth_state: :authenticating}), do: "Signing In..."
  defp status_title(_), do: "Not Connected"

  defp status_subtitle(%{auth_state: :authenticated, principal: p}) when is_binary(p), do: p
  defp status_subtitle(%{auth_state: :expired, principal: p}) when is_binary(p), do: p
  defp status_subtitle(_), do: "Kerberos authentication"

  defp default_realm do
    # Try app config first, then discover from system Kerberos config
    case Application.get_env(:auther, :default_realm) do
      nil -> discover_realm()
      realm -> realm
    end
  end

  defp discover_realm do
    # Try reading default_realm from /etc/krb5.conf
    with {:ok, contents} <- File.read("/etc/krb5.conf"),
         [_, realm] <- Regex.run(~r/default_realm\s*=\s*(\S+)/i, contents) do
      String.upcase(realm)
    else
      _ ->
        # Fallback: try `krb5-config` or similar
        case System.cmd("sh", ["-c", "defaults read /Library/Preferences/edu.mit.Kerberos 2>/dev/null || true"],
               stderr_to_stdout: true) do
          {output, 0} ->
            case Regex.run(~r/default_realm\s*=\s*(\S+)/i, output) do
              [_, realm] -> String.upcase(realm)
              _ -> nil
            end

          _ -> nil
        end
    end
  end

  defp version do
    case :application.get_key(:auther, :vsn) do
      {:ok, vsn} -> to_string(vsn)
      _ -> "0.1"
    end
  end
end
