"use client";
import { signInWithGitHub } from "@/lib/auth-client";

export function SignInButton({ next = "/", label = "Sign in with GitHub", primary = false }: { next?: string; label?: string; primary?: boolean }) {
  return <button type="button" className={`btn${primary ? " btn-primary" : ""} w-fit`} onClick={() => signInWithGitHub(next)}>{label}</button>;
}
