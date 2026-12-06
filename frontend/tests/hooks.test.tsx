import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { useFetch } from "@/lib/hooks";
import { json, mockApi } from "./helpers";

function Probe({ path }: { path: string }) {
  const { data, loading, reload } = useFetch<{ n: number }>(path);
  return (
    <div>
      <p data-testid="state">{loading ? "loading" : "idle"}</p>
      <p data-testid="data">{data ? `n=${data.n}` : "none"}</p>
      <button onClick={reload}>reload</button>
    </div>
  );
}

describe("useFetch", () => {
  it("shows loading only on the first load; a refresh keeps the current data on screen", async () => {
    let n = 0;
    let release: () => void = () => {};
    mockApi({ "GET /thing": () => (n++ === 0 ? json({ n: 1 }) : new Promise<Response>((res) => { release = () => res(json({ n: 2 })); })) });
    render(<Probe path="/thing" />);
    expect(screen.getByTestId("state")).toHaveTextContent("loading");
    await waitFor(() => expect(screen.getByTestId("data")).toHaveTextContent("n=1"));
    await userEvent.setup().click(screen.getByRole("button", { name: "reload" }));
    expect(screen.getByTestId("data")).toHaveTextContent("n=1");  // still visible while refreshing
    expect(screen.getByTestId("state")).toHaveTextContent("idle");
    await act(async () => release());
    await waitFor(() => expect(screen.getByTestId("data")).toHaveTextContent("n=2"));
  });

  it("drops the old resource when the path changes", async () => {
    mockApi({ "GET /a": { n: 1 }, "GET /b": () => new Promise<Response>(() => {}) });
    const { rerender } = render(<Probe path="/a" />);
    await waitFor(() => expect(screen.getByTestId("data")).toHaveTextContent("n=1"));
    rerender(<Probe path="/b" />);
    await waitFor(() => expect(screen.getByTestId("data")).toHaveTextContent("none"));
    expect(screen.getByTestId("state")).toHaveTextContent("loading");
  });
});
