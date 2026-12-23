import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App shell", () => {
  it("renders the product header and status region", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "FXGuard" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "api-status" })).toBeTruthy();
  });
});
