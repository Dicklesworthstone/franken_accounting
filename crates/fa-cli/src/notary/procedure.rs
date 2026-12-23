//! Replay and the original run share one robot schema and presentation.
use crate::cli::{Out, emit_procedure_run};
use fa_lantern::{ProcedureDetail, ProcedureRun};

pub(super) fn render(out: &Out, run: &ProcedureRun, detail: &ProcedureDetail, digest: &str) {
    out.known_at(run.coordinate.known_at);
    out.effective(
        run.coordinate
            .effective_through
            .map_or_else(|| "all".into(), |d| format!("through:{}", d.render())),
    );
    emit_procedure_run(out, run, detail, Some(digest), None);
}
