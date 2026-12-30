//! Pipeline execution framework with ordered stages and inverse operations.
//!
//! A [`Pipeline`] is an ordered sequence of [`Stage`] implementations that
//! execute sequentially. After all stages complete, their
//! [`run_inverse`](Stage::run_inverse) methods are called in reverse order
//! for cleanup.
//!
//! Stages are typically built by [`StageRegistry::build_all`](crate::registry::StageRegistry::build_all)
//! or [`StageRegistry::build_with_config`](crate::registry::StageRegistry::build_with_config),
//! which resolves ordering constraints into a deterministic execution order.
//!
//! # Stage lifecycle
//!
//! 1. `run` is called for each stage in order.
//!    - `Ok(StageOutcome::Continue)` -- continue to the next stage.
//!    - `Ok(StageOutcome::Stop)` -- stop the pipeline gracefully (no error).
//!    - `Err(PipelineError)` -- stop the pipeline with an error.
//! 2. After the forward pass, also one that ended with an error, `run_inverse`
//!    is called for every stage that successfully ran, in reverse order.
//! 3. If any `run_inverse` returns `Err`, the pipeline stops immediately.

use async_trait::async_trait;
use std::sync::Arc;

use crate::config::ServerConfigurationBlock;
use crate::registry::StageConstraint;

/// What the pipeline does after a stage's [`run`](Stage::run) succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageOutcome {
    /// Run the next stage.
    Continue,
    /// Skip the remaining stages. This is a graceful stop, not an error:
    /// the inverse pass still runs for the stages that ran, this one
    /// included.
    Stop,
}

/// Error type for pipeline execution failures.
///
/// A [`PipelineError::Custom`] carries a human-readable message from the
/// failing stage. A graceful stop is [`StageOutcome::Stop`], not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    /// Custom error from a stage
    Custom(String),
}

impl PipelineError {
    /// Create a custom pipeline error with the given message.
    #[inline]
    pub fn custom(msg: impl Into<String>) -> Self {
        Self::Custom(msg.into())
    }
}

impl std::fmt::Display for PipelineError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custom(msg) => write!(f, "pipeline error: {msg}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// A processing step in the execution pipeline.
///
/// Stages are the core abstraction for request/response processing in Ferric.
/// Each stage receives a mutable reference to a context `C` and decides
/// whether to continue, stop, or error.
///
/// # Lifecycle
///
/// 1. [`run`](Self::run) is called during the forward pass.
/// 2. [`run_inverse`](Self::run_inverse) is called during the reverse pass
///    (cleanup), only for stages that successfully executed.
///
/// # Ordering
///
/// Stages declare [`Before`](StageConstraint::Before) /
/// [`After`](StageConstraint::After) constraints via [`constraints`](Self::constraints).
/// The [`StageRegistry`](crate::registry::StageRegistry) resolves these
/// into a total order using topological sort.
///
/// # Example
///
/// ```ignore
/// use async_trait::async_trait;
/// use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
/// use ferric_core::registry::StageConstraint;
///
/// struct AuthStage;
///
/// #[async_trait(?Send)]
/// impl Stage<MyContext> for AuthStage {
///     fn name(&self) -> &str { "auth" }
///
///     fn constraints(&self) -> Vec<StageConstraint> {
///         vec![StageConstraint::After("logging".to_string())]
///     }
///
///     async fn run(&self, ctx: &mut MyContext) -> Result<StageOutcome, PipelineError> {
///         // ... authenticate request ...
///         Ok(StageOutcome::Continue)
///     }
///
///     async fn run_inverse(&self, ctx: &mut MyContext) -> Result<(), PipelineError> {
///         // ... cleanup auth state ...
///         Ok(())
///     }
/// }
/// ```
#[async_trait(?Send)]
pub trait Stage<C>: Send + Sync {
    /// Returns the unique name of this stage.
    ///
    /// The name is used for [`StageConstraint::Before`] and
    /// [`StageConstraint::After`] references from other stages. It must
    /// be unique within a single [`StageRegistry`](crate::registry::StageRegistry).
    fn name(&self) -> &str;

    /// Returns ordering constraints for this stage.
    ///
    /// Override this method to declare that this stage must run before or
    /// after another named stage. Return an empty `Vec` (the default) if
    /// there are no ordering requirements.
    ///
    /// # Example
    ///
    /// ```ignore
    /// fn constraints(&self) -> Vec<StageConstraint> {
    ///     vec![StageConstraint::After("logging".to_string())]
    /// }
    /// ```
    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        Vec::new()
    }

    /// Execute the stage with the given context.
    ///
    /// # Return values
    ///
    /// - `Ok(StageOutcome::Continue)` -- continue to the next stage.
    /// - `Ok(StageOutcome::Stop)` -- stop the pipeline gracefully (no error,
    ///   remaining stages are skipped).
    /// - `Err(PipelineError)` -- stop the pipeline with an error. Inverse
    ///   operations still run for stages that already executed.
    ///
    /// # Data sharing
    ///
    /// Use `ctx.extensions` (a type map) to store data during `run` that
    /// `run_inverse` will read later.
    async fn run(&self, ctx: &mut C) -> Result<StageOutcome, PipelineError>;

    /// Cleanup operation for this stage, called in reverse execution order.
    ///
    /// `run_inverse` is called after the forward pass completes (successfully
    /// or with error) for every stage whose `run` returned `Ok`. Stages whose
    /// `run` returned `Err` are not cleaned up.
    ///
    /// Use this to release resources, flush buffers, or inject response
    /// headers. If you stored data in `ctx.extensions` during `run`, retrieve
    /// it here (and remove it with `ctx.extensions.remove::<T>()`).
    #[inline]
    async fn run_inverse(&self, _ctx: &mut C) -> Result<(), PipelineError> {
        Ok(())
    }

    /// Returns whether this stage should be included in the pipeline for the
    /// given configuration block.
    ///
    /// Called once per stage when building a pipeline with
    /// [`StageRegistry::build_with_config`](crate::registry::StageRegistry::build_with_config).
    /// Return `false` to exclude the stage entirely (it will not appear in
    /// the pipeline at all). The default returns `true`.
    #[inline]
    fn is_applicable(&self, _config: Option<&ServerConfigurationBlock>) -> bool {
        true
    }

    /// Called when the request goes away while the pipeline runs, for example
    /// because the client cancelled it. No other method of this stage is called
    /// for the request after that, in particular not `run_inverse`.
    ///
    /// It is also called for a stage that has not run, so what `run` left in the
    /// context has to tell. The default does nothing.
    #[inline]
    fn cancelled(&self, _ctx: &mut C) {}
}

/// Observability hooks invoked around each stage during pipeline execution.
///
/// Implement this trait to instrument stage execution (e.g. emit per-stage
/// trace spans, log timing) without coupling the [`Pipeline`] to
/// observability code. Pass the hooks to
/// [`Pipeline::execute_with_hooks`].
///
/// All methods have default no-op implementations. The returned futures
/// need not be `Send`: hooks run inside the pipeline future, which stays on
/// one thread-per-core worker.
pub trait StageHooks<C>: Send + Sync {
    /// Called before a stage's `run` method is invoked.
    #[inline]
    fn before_stage(&mut self, _stage: &dyn Stage<C>) -> impl Future<Output = ()> {
        async {}
    }

    /// Called after a stage's `run` method completes.
    /// `result` is the outcome of `stage.run(ctx)`.
    #[inline]
    fn after_stage(
        &mut self,
        _stage: &dyn Stage<C>,
        _result: &Result<StageOutcome, PipelineError>,
        _ctx: &mut C,
    ) -> impl Future<Output = ()> {
        async {}
    }

    /// Called before a stage's `run_inverse` method is invoked.
    #[inline]
    fn before_stage_inverse(&mut self, _stage: &dyn Stage<C>) -> impl Future<Output = ()> {
        async {}
    }

    /// Called after a stage's `run_inverse` method completes.
    #[inline]
    fn after_stage_inverse(
        &mut self,
        _stage: &dyn Stage<C>,
        _result: &Result<(), PipelineError>,
        _ctx: &mut C,
    ) -> impl Future<Output = ()> {
        async {}
    }
}

/// What a forward pass without its inverse pass leaves to do.
#[must_use = "the inverse pass still has to run for the executed stages"]
pub struct ForwardPass<'a, C> {
    /// The stages whose `run` returned `Ok`, for [`Pipeline::execute_inverse`].
    pub executed_stages: Vec<&'a Arc<dyn Stage<C>>>,
    /// The error of the stage that ended the pass.
    pub result: Result<(), PipelineError>,
}

/// An ordered sequence of [`Stage`] instances to be executed.
///
/// Pipelines are built by [`StageRegistry::build_all`](crate::registry::StageRegistry::build_all)
/// or [`StageRegistry::build_with_config`](crate::registry::StageRegistry::build_with_config).
/// They execute stages in order and run inverse (cleanup) operations in
/// reverse order after the forward pass completes.
///
/// # Execution modes
///
/// | Method | Inverse pass | Hooks |
/// |---|---|---|
/// | [`execute`](Self::execute) | automatic | no |
/// | [`execute_with_hooks`](Self::execute_with_hooks) | automatic | yes |
/// | [`execute_without_inverse`](Self::execute_without_inverse) | manual | no |
/// | [`execute_without_inverse_with_hooks`](Self::execute_without_inverse_with_hooks) | manual | yes |
///
/// Use the `*_without_inverse` variants to do something between the two passes,
/// such as to turn an error into a response that the inverse pass sees.
#[derive(Default)]
pub struct Pipeline<C> {
    stages: Vec<Arc<dyn Stage<C>>>,
}

// The derived impl would need `C: Clone`.
impl<C> Clone for Pipeline<C> {
    fn clone(&self) -> Self {
        Self {
            stages: self.stages.clone(),
        }
    }
}

impl<C> Pipeline<C> {
    /// Create a new empty pipeline.
    ///
    /// Prefer building pipelines via
    /// [`StageRegistry::build_all`](crate::registry::StageRegistry::build_all)
    /// rather than constructing them manually.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self { stages: vec![] }
    }

    /// Add a stage to the end of the pipeline.
    ///
    /// The stage will execute after all previously added stages.
    #[inline]
    #[must_use]
    pub fn add_stage(mut self, stage: Arc<dyn Stage<C>>) -> Self {
        self.stages.push(stage);
        self
    }

    /// The part of the pipeline that begins with the stage `name`, or `None`
    /// without such a stage.
    #[must_use]
    pub fn starting_at(&self, name: &str) -> Option<Self> {
        let first = self.stages.iter().position(|stage| stage.name() == name)?;
        Some(Self {
            stages: self.stages.iter().skip(first).cloned().collect(),
        })
    }

    /// Execute the pipeline, running inverse operations in reverse order on completion.
    ///
    /// Stages execute in order until one returns `Ok(StageOutcome::Stop)` or
    /// an error.
    /// After the forward pass, [`run_inverse`](Stage::run_inverse) is called
    /// for all executed stages in reverse order. If any `run_inverse` returns
    /// `Err`, execution stops immediately.
    ///
    /// # Errors
    ///
    /// Returns the first stage error, or else the first `run_inverse` error.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute(&self, ctx: &mut C) -> Result<(), PipelineError> {
        self.execute_with_hooks(ctx, &mut NoHooks).await
    }

    /// Execute stages without running inverse operations.
    ///
    /// Pass the stages of the returned [`ForwardPass`] to
    /// [`execute_inverse`](Self::execute_inverse), also if a stage failed.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute_without_inverse<'a>(&'a self, ctx: &mut C) -> ForwardPass<'a, C> {
        self.execute_without_inverse_with_hooks(ctx, &mut NoHooks)
            .await
    }

    /// Tells every stage that the request is gone, see [`Stage::cancelled`].
    #[inline]
    pub fn cancelled(&self, ctx: &mut C) {
        for stage in self.stages.iter().rev() {
            stage.cancelled(ctx);
        }
    }

    /// Execute inverse (cleanup) operations for the given stages in reverse order.
    ///
    /// Pass the list returned by [`execute_without_inverse`](Self::execute_without_inverse).
    ///
    /// # Errors
    ///
    /// Returns the first `run_inverse` error; later stages in the list are not cleaned up.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute_inverse<'a>(
        &'a self,
        ctx: &mut C,
        executed_stages: Vec<&'a Arc<dyn Stage<C>>>,
    ) -> Result<(), PipelineError> {
        self.execute_inverse_with_hooks(ctx, executed_stages, &mut NoHooks)
            .await
    }

    /// Execute inverse operations for the given stages with per-stage hooks.
    ///
    /// Same as [`execute_inverse`](Self::execute_inverse), but invokes
    /// [`StageHooks::before_stage_inverse`] and
    /// [`StageHooks::after_stage_inverse`] around each cleanup call.
    ///
    /// # Errors
    ///
    /// Returns the first `run_inverse` error; later stages in the list are not cleaned up.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute_inverse_with_hooks<'a, H: StageHooks<C>>(
        &'a self,
        ctx: &mut C,
        executed_stages: Vec<&'a Arc<dyn Stage<C>>>,
        hooks: &mut H,
    ) -> Result<(), PipelineError> {
        for stage in executed_stages.iter().rev() {
            hooks.before_stage_inverse(stage.as_ref()).await;
            let result = stage.run_inverse(ctx).await;
            hooks
                .after_stage_inverse(stage.as_ref(), &result, ctx)
                .await;
            result?;
        }
        Ok(())
    }

    /// Execute the pipeline with per-stage hooks, running inverse operations in reverse order.
    ///
    /// Behaves identically to [`execute`](Self::execute), but invokes the
    /// provided `hooks` before and after each stage's `run` and `run_inverse`
    /// methods. This allows callers to instrument stage execution (e.g., emit
    /// per-stage trace spans) without coupling the Pipeline to observability code.
    ///
    /// # Errors
    ///
    /// Returns the first stage error, or else the first `run_inverse` error.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute_with_hooks<H: StageHooks<C>>(
        &self,
        ctx: &mut C,
        hooks: &mut H,
    ) -> Result<(), PipelineError> {
        let ForwardPass {
            executed_stages,
            result,
        } = self.execute_without_inverse_with_hooks(ctx, hooks).await;
        let inverse_result = self
            .execute_inverse_with_hooks(ctx, executed_stages, hooks)
            .await;
        result.and(inverse_result)
    }

    /// Execute stages without running inverse operations, with per-stage hooks.
    ///
    /// Behaves identically to [`execute_without_inverse`](Self::execute_without_inverse),
    /// but invokes the provided `hooks` before and after each stage's `run` method.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    pub async fn execute_without_inverse_with_hooks<'a, H: StageHooks<C>>(
        &'a self,
        ctx: &mut C,
        hooks: &mut H,
    ) -> ForwardPass<'a, C> {
        let mut executed_stages = Vec::with_capacity(self.stages.len());
        for stage in &self.stages {
            hooks.before_stage(stage.as_ref()).await;
            let result = stage.run(ctx).await;
            hooks.after_stage(stage.as_ref(), &result, ctx).await;
            let outcome = match result {
                Ok(outcome) => outcome,
                Err(error) => {
                    return ForwardPass {
                        executed_stages,
                        result: Err(error),
                    };
                }
            };
            executed_stages.push(stage);
            match outcome {
                StageOutcome::Continue => {}
                StageOutcome::Stop => break,
            }
        }
        ForwardPass {
            executed_stages,
            result: Ok(()),
        }
    }
}

/// Hooks that do nothing, for the pipeline entry points that take no hooks.
struct NoHooks;

impl<C> StageHooks<C> for NoHooks {}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingStage {
        name: &'static str,
        outcome: Result<StageOutcome, PipelineError>,
    }

    #[async_trait(?Send)]
    impl Stage<Vec<String>> for RecordingStage {
        fn name(&self) -> &str {
            self.name
        }

        async fn run(&self, ctx: &mut Vec<String>) -> Result<StageOutcome, PipelineError> {
            ctx.push(format!("run {}", self.name));
            self.outcome.clone()
        }

        async fn run_inverse(&self, ctx: &mut Vec<String>) -> Result<(), PipelineError> {
            ctx.push(format!("inverse {}", self.name));
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingHooks {
        calls: Vec<String>,
    }

    impl StageHooks<Vec<String>> for RecordingHooks {
        async fn before_stage(&mut self, stage: &dyn Stage<Vec<String>>) {
            self.calls.push(format!("before {}", stage.name()));
        }

        async fn after_stage(
            &mut self,
            stage: &dyn Stage<Vec<String>>,
            _result: &Result<StageOutcome, PipelineError>,
            _ctx: &mut Vec<String>,
        ) {
            self.calls.push(format!("after {}", stage.name()));
        }

        async fn before_stage_inverse(&mut self, stage: &dyn Stage<Vec<String>>) {
            self.calls.push(format!("before inverse {}", stage.name()));
        }

        async fn after_stage_inverse(
            &mut self,
            stage: &dyn Stage<Vec<String>>,
            _result: &Result<(), PipelineError>,
            _ctx: &mut Vec<String>,
        ) {
            self.calls.push(format!("after inverse {}", stage.name()));
        }
    }

    /// The stages `a`, `b` and `c`, of which `b` has this outcome.
    fn pipeline(outcome_of_b: Result<StageOutcome, PipelineError>) -> Pipeline<Vec<String>> {
        [
            ("a", Ok(StageOutcome::Continue)),
            ("b", outcome_of_b),
            ("c", Ok(StageOutcome::Continue)),
        ]
        .into_iter()
        .fold(Pipeline::new(), |pipeline, (name, outcome)| {
            pipeline.add_stage(Arc::new(RecordingStage { name, outcome }))
        })
    }

    fn stopping_pipeline() -> Pipeline<Vec<String>> {
        pipeline(Ok(StageOutcome::Stop))
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    // Requirement: stages run in order until one returns Stop; then
    // run_inverse runs for every stage that ran, in reverse order.
    const STOPPED_AT_B: [&str; 4] = ["run a", "run b", "inverse b", "inverse a"];

    #[test]
    fn execute_stops_at_false_and_unwinds_in_reverse() {
        let pipeline = stopping_pipeline();
        let mut ctx = Vec::new();
        assert_eq!(block_on(pipeline.execute(&mut ctx)), Ok(()));
        assert_eq!(ctx, STOPPED_AT_B);
    }

    #[test]
    fn execute_with_hooks_wraps_each_call_in_its_hooks() {
        let pipeline = stopping_pipeline();
        let mut ctx = Vec::new();
        let mut hooks = RecordingHooks::default();
        assert_eq!(
            block_on(pipeline.execute_with_hooks(&mut ctx, &mut hooks)),
            Ok(())
        );
        assert_eq!(ctx, STOPPED_AT_B);
        assert_eq!(
            hooks.calls,
            [
                "before a",
                "after a",
                "before b",
                "after b",
                "before inverse b",
                "after inverse b",
                "before inverse a",
                "after inverse a",
            ]
        );
    }

    // Requirement: after an error, run_inverse runs for the stages that ran
    // before the failed one, and the caller gets the error of the stage.
    #[test]
    fn an_error_unwinds_the_stages_before_it() {
        let error = PipelineError::custom("b failed");
        let pipeline = pipeline(Err(error.clone()));
        let mut ctx = Vec::new();
        assert_eq!(block_on(pipeline.execute(&mut ctx)), Err(error.clone()));
        assert_eq!(ctx, ["run a", "run b", "inverse a"]);

        let mut ctx = Vec::new();
        let pass = block_on(pipeline.execute_without_inverse(&mut ctx));
        assert_eq!(pass.result, Err(error));
        assert_eq!(
            block_on(pipeline.execute_inverse(&mut ctx, pass.executed_stages)),
            Ok(())
        );
        assert_eq!(ctx, ["run a", "run b", "inverse a"]);
    }

    // Requirement: work that a stage put off goes on from that stage, and the stages
    // before it have no part in it.
    #[test]
    fn a_pipeline_can_begin_at_a_stage() {
        let whole = pipeline(Ok(StageOutcome::Continue));
        let mut ctx = Vec::new();
        let rest = whole.starting_at("b").unwrap();
        assert_eq!(block_on(rest.execute(&mut ctx)), Ok(()));
        assert_eq!(ctx, ["run b", "run c", "inverse c", "inverse b"]);
        assert!(whole.starting_at("d").is_none());
    }

    #[test]
    fn split_execution_matches_execute() {
        let pipeline = stopping_pipeline();
        let mut ctx = Vec::new();
        let pass = block_on(pipeline.execute_without_inverse(&mut ctx));
        assert_eq!(pass.result, Ok(()));
        assert_eq!(ctx, ["run a", "run b"]);
        assert_eq!(
            block_on(pipeline.execute_inverse(&mut ctx, pass.executed_stages)),
            Ok(())
        );
        assert_eq!(ctx, STOPPED_AT_B);
    }
}
