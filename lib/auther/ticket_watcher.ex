defmodule Auther.TicketWatcher do
  @moduledoc """
  Periodically checks Kerberos ticket status and notifies AuthServer
  when tickets expire or need renewal.
  """
  use GenServer
  require Logger

  @check_interval :timer.minutes(1)

  def start_link(_opts) do
    GenServer.start_link(__MODULE__, [], name: __MODULE__)
  end

  @impl true
  def init(_) do
    schedule_check()
    {:ok, %{last_state: nil}}
  end

  @impl true
  def handle_info(:check_tickets, state) do
    current = check_ticket_state()

    if current != state.last_state do
      Logger.info("Ticket state changed: #{inspect(state.last_state)} -> #{inspect(current)}")

      case current do
        :no_tickets ->
          send(Auther.AuthServer, :ticket_expired)

        _ ->
          :ok
      end
    end

    schedule_check()
    {:noreply, %{state | last_state: current}}
  end

  defp check_ticket_state do
    case ExKrb5.list_credentials() do
      {:ok, creds} when is_list(creds) and length(creds) > 0 -> :valid
      _ -> :no_tickets
    end
  end

  defp schedule_check do
    Process.send_after(self(), :check_tickets, @check_interval)
  end
end
