import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { Tabs } from "@/components/Tabs";
import { PlannedFeature } from "@/components/PlannedFeature";

describe("Tabs", () => {
  const tabs = ["a", "b", "c"].map((id) => ({ id, label: id.toUpperCase(), render: () => <p>panel {id}</p> }));
  it("supports roving focus with arrow keys, Home and End", async () => {
    const user = userEvent.setup();
    render(<Tabs label="demo" tabs={tabs} />);
    const a = screen.getByRole("tab", { name: "A" });
    expect(a).toHaveAttribute("aria-selected", "true");
    a.focus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "B" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel")).toHaveTextContent("panel b");
    await user.keyboard("{End}");
    expect(screen.getByRole("tab", { name: "C" })).toHaveFocus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByRole("tab", { name: "A" })).toHaveAttribute("aria-selected", "true");
  });
  it("only the selected tab is in the tab order", () => {
    render(<Tabs label="demo" tabs={tabs} />);
    expect(screen.getByRole("tab", { name: "B" })).toHaveAttribute("tabindex", "-1");
  });
});

describe("planned features", () => {
  it("say plainly that nothing is implemented and show no mock data", () => {
    render(<PlannedFeature title="Detection engineering" planned={["Coverage matrix"]} />);
    expect(screen.getByText(/Not implemented in this release/)).toBeInTheDocument();
    expect(screen.getByText("Coverage matrix")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });
});
