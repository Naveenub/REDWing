import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PriorityBadge, SeverityBadge, StatusBadge } from "@/components/badges";

describe("badges carry meaning in text, not color alone", () => {
  it("labels every severity and the unassessed case", () => {
    render(<><SeverityBadge severity={1} /><SeverityBadge severity={4} /><SeverityBadge severity={null} /></>);
    expect(screen.getByText("SEV-1 Critical")).toBeInTheDocument();
    expect(screen.getByText("SEV-4 Low")).toBeInTheDocument();
    expect(screen.getByText("Severity not assessed")).toBeInTheDocument();
  });
  it("marks provisional priorities", () => {
    render(<PriorityBadge priority={2} provisional />);
    expect(screen.getByText("High (provisional)")).toBeInTheDocument();
  });
  it("humanizes status values", () => {
    render(<StatusBadge value="pending_verification" />);
    expect(screen.getByText("pending verification")).toBeInTheDocument();
  });
});
