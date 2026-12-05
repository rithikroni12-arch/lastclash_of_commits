import { ArrowUp } from "lucide-react";

export default function MetricCard({
  icon: Icon,
  iconColor = "blue",
  value,
  title,
  change,
  trendColor = "green",
}) {
  return (
    <div className="metric-card">
      <div className={`metric-icon-wrap ${iconColor}`}>
        {Icon ? <Icon size={20} strokeWidth={2.1} /> : null}
      </div>

      <div className="metric-body">
        <div className="metric-value-row">
          <span className="metric-value">{value}</span>
          {change ? (
            <span className={`metric-trend ${trendColor}`}>
              <ArrowUp size={12} strokeWidth={2.5} />
              <span>{change}</span>
            </span>
          ) : null}
        </div>
        <div className="metric-title">{title}</div>
      </div>
    </div>
  );
}
