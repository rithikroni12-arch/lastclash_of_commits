import { NavLink } from "react-router-dom";
import {
  LayoutDashboard,
  Sparkles,
  CheckSquare,
  ListChecks,
  Shield,
  Zap,
  FileSearch,
  Crosshair,
  GitBranch,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";

const NAV_ITEMS = [
  { label: "Dashboard", path: "/dashboard", icon: LayoutDashboard },
  { label: "AI Assistant", path: "/assistant", icon: Sparkles },
  { label: "Approvals", path: "/approvals", icon: CheckSquare },
  { label: "Audit Trail", path: "/audit", icon: ListChecks },
  { label: "Policies", path: "/policies", icon: Shield },
  { label: "Attack Simulator", path: "/simulator", icon: Zap },
  { label: "Document Scanner", path: "/scanner", icon: FileSearch },
  { label: "Honeytrap", path: "/honeytrap", icon: Crosshair },
  { label: "Incidents", path: "/incidents", icon: GitBranch },
  { label: "Settings", path: "/settings", icon: Settings },
];

export default function Sidebar({ isOpen, onClose }) {
  return (
    <aside className={`sidebar ${isOpen ? "open" : ""}`} aria-label="Primary Navigation">
      <div className="sidebar-brand">
        <NavLink to="/dashboard" className="sidebar-brand-link" onClick={onClose}>
          <svg
            width="28"
            height="30"
            viewBox="0 0 28 30"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-hidden="true"
          >
            <path
              d="M14 1.5L3 6V14.5C3 21.4 7.7 27.6 14 29C20.3 27.6 25 21.4 25 14.5V6L14 1.5Z"
              fill="#FFFFFF"
            />
            <path
              d="M17.5 13.8H14V16H15.9C15.5 17.2 14.5 17.9 13.3 17.9C11.7 17.9 10.6 16.7 10.6 14.9C10.6 13.1 11.7 11.9 13.3 11.9C14.3 11.9 15 12.3 15.5 12.9L17.2 11.5C16.3 10.4 14.9 9.7 13.3 9.7C10.4 9.7 8.2 11.9 8.2 14.9C8.2 17.9 10.4 20.1 13.3 20.1C16.2 20.1 18.1 18.1 18.1 15C18.1 14.6 18 14.2 17.9 13.8H17.5Z"
              fill="#102642"
            />
          </svg>
          <span className="sidebar-brand-text">GATEWISE</span>
        </NavLink>

        <button
          type="button"
          className="sidebar-close-btn"
          onClick={onClose}
          aria-label="Close navigation menu"
        >
          <X size={18} />
        </button>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map(({ label, path, icon: Icon }) => (
          <NavLink
            key={path}
            to={path}
            onClick={onClose}
            className={({ isActive }) => `sidebar-link ${isActive ? "active" : ""}`}
          >
            <Icon size={17} strokeWidth={2} />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="sidebar-status-box">
          <div className="sidebar-status-icon">
            <ShieldCheck size={16} />
          </div>
          <div>
            <div className="sidebar-status-title">Security Active</div>
            <div className="sidebar-status-sub">All systems operational</div>
          </div>
        </div>
      </div>
    </aside>
  );
}
