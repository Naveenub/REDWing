"use client";
import { AppShell } from "@/components/AppShell";
import { CommandCenter } from "@/features/CommandCenter";

export default function Home() {
  return <AppShell><CommandCenter /></AppShell>;
}
