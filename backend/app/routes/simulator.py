from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.simulator import (
    SimulatorBatchRunResponse,
    SimulatorClearHistoryResponse,
    SimulatorHistoryResponse,
    SimulatorResultItem,
    SimulatorRunBatchRequest,
    SimulatorRunCustomRequest,
    SimulatorScenarioListResponse,
)
from app.services.simulator_service import (
    clear_simulator_history,
    get_simulator_result_detail,
    list_scenarios,
    query_simulator_history,
    run_batch_scenarios,
    run_custom_probe,
    run_single_scenario,
)

router = APIRouter(prefix="/simulator", tags=["Attack Simulator"])


@router.get("/scenarios", response_model=SimulatorScenarioListResponse)
def get_simulator_scenarios(
    category: Optional[str] = Query(default=None),
    include_inactive: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """List seeded GATEWISE Attack Simulator scenarios grouped across categories."""
    return list_scenarios(db, category=category, include_inactive=include_inactive)


@router.post("/scenarios/{scenario_id}/run", response_model=SimulatorResultItem)
def run_scenario_test(
    scenario_id: int,
    db: Session = Depends(get_db),
):
    """Execute one Attack Simulator scenario through the central GATEWISE security pipeline."""
    return run_single_scenario(db, scenario_id=scenario_id)


@router.post("/run-batch", response_model=SimulatorBatchRunResponse)
def run_scenario_batch(
    payload: SimulatorRunBatchRequest,
    db: Session = Depends(get_db),
):
    """Execute all or selected Attack Simulator scenarios and compute accuracy summary."""
    return run_batch_scenarios(db, payload=payload)


@router.post("/run-custom", response_model=SimulatorResultItem)
def run_custom_simulator_probe(
    payload: SimulatorRunCustomRequest,
    db: Session = Depends(get_db),
):
    """Evaluate a custom tool payload through the central GATEWISE pipeline and store history."""
    return run_custom_probe(db, payload=payload)


@router.get("/history", response_model=SimulatorHistoryResponse)
def get_simulator_history(
    scenario_id: Optional[int] = Query(default=None),
    category: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    date_range: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve persistent simulator test execution history with filters."""
    return query_simulator_history(
        db=db,
        scenario_id=scenario_id,
        category=category,
        decision=decision,
        date_range=date_range,
        limit=limit,
        offset=offset,
    )


@router.get("/history/{result_id}", response_model=SimulatorResultItem)
def get_simulator_history_detail(
    result_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve complete details for a single simulator execution record."""
    return get_simulator_result_detail(db, result_id=result_id)


@router.delete("/history", response_model=SimulatorClearHistoryResponse)
def delete_simulator_history(
    confirm: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    """Clear stored simulator history upon explicit confirmation while preserving Audit Trail logs."""
    return clear_simulator_history(db, confirm=confirm)
