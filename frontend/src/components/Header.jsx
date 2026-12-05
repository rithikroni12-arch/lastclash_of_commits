import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Bell, Menu, Search } from "lucide-react";
import { checkBackendHealth } from "../services/healthService";

export default function Header({ onMenuToggle }) {
  const navigate = useNavigate();
  const [searchValue, setSearchValue] = useState("");
  const [health, setHealth] = useState({
    state: "checking",
    label: "Checking API...",
  });

  const runHealthCheck = async () => {
    setHealth((prev) => ({ ...prev, state: "checking", label: "Checking API..." }));
    const result = await checkBackendHealth();
    setHealth(result);
  };

  useEffect(() => {
    let mounted = true;
    checkBackendHealth().then((result) => {
      if (mounted) {
        setHealth(result);
      }
    });
    const interval = setInterval(() => {
      checkBackendHealth().then((result) => {
        if (mounted) {
          setHealth(result);
        }
      });
    }, 30000);

    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  return (
    <header className="app-header">
      <div className="header-left">
        <button
          type="button"
          className="mobile-menu-btn"
          onClick={onMenuToggle}
          aria-label="Open navigation menu"
        >
          <Menu size={18} />
        </button>

        <div className="header-search">
          <Search size={15} className="header-search-icon" />
          <input
            type="text"
            className="header-search-input"
            placeholder="Search events, actions..."
            value={searchValue}
            onChange={(e) => setSearchValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && searchValue.trim()) {
                navigate(`/audit?search=${encodeURIComponent(searchValue.trim())}`);
              }
            }}
            aria-label="Search events and actions"
          />
        </div>
      </div>

      <div className="header-right">
        <button
          type="button"
          className={`api-status-pill ${health.state}`}
          onClick={runHealthCheck}
          title={health.error ? `${health.label}: ${health.error} (Click to recheck)` : `${health.label} (Click to recheck)`}
        >
          <span className="api-status-dot" />
          <span className="api-status-text">{health.label}</span>
        </button>

        <button
          type="button"
          className="header-icon-btn"
          aria-label="Notifications"
          title="View pending security approvals"
          onClick={() => navigate("/approvals")}
        >
          <Bell size={18} />
        </button>

        <div className="header-avatar" title="John Doe">
          JD
        </div>
      </div>
    </header>
  );
}
