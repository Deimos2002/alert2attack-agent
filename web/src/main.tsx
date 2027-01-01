import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Link, NavLink, Navigate, Outlet, RouterProvider, ScrollRestoration, createBrowserRouter, useLocation } from "react-router-dom";
import { CasePage } from "./features/CasePage";
import { LoginGate } from "./features/LoginGate";
import { QueuePage } from "./features/QueuePage";
import { SearchPage } from "./features/SearchPage";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Scenarios are static files on disk; investigations change only when one
      // is run. Neither benefits from refetching every time a window refocuses.
      refetchOnWindowFocus: false,
      staleTime: 30_000,
      retry: 1,
    },
  },
});

function navClass({ isActive }: { isActive: boolean }) {
  return `text-sm transition-colors duration-200 ${isActive ? "text-accent" : "text-dim hover:text-accent"}`;
}

function Shell() {
  const onCase = useLocation().pathname.startsWith("/cases/");
  return (
    <LoginGate>
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-sm focus:text-ink"
      >
        Skip to content
      </a>
      <header className="sticky top-0 z-10 border-b border-edge bg-ink" style={{ viewTransitionName: "top-bar" }}>
        <div className="mx-auto flex h-14 max-w-[80rem] items-center justify-between gap-6 px-4 sm:px-6">
          <Link to="/" viewTransition className="text-[15px] font-semibold text-accent">
            alert2attack
          </Link>
          <nav aria-label="Main" className="flex items-center gap-6">
            <NavLink to="/" end viewTransition className={(s) => navClass({ isActive: s.isActive || onCase })}>
              Alerts
            </NavLink>
            <NavLink to="/search" viewTransition className={navClass}>
              Techniques
            </NavLink>
          </nav>
        </div>
      </header>
      <main id="main" className="mx-auto w-full max-w-[80rem] px-4 pt-6 pb-20 sm:px-6">
        <Outlet />
      </main>
      <ScrollRestoration />
    </LoginGate>
  );
}

// A data router, because view transitions need one.
const router = createBrowserRouter([
  {
    element: <Shell />,
    children: [
      { path: "/", element: <QueuePage /> },
      { path: "/cases/:scenarioId", element: <CasePage /> },
      { path: "/search", element: <SearchPage /> },
      { path: "*", element: <Navigate to="/" replace /> },
    ],
  },
], { basename: import.meta.env.BASE_URL });

const root = document.getElementById("root");
if (!root) throw new Error("#root is missing from index.html");

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
