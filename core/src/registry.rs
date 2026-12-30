//! Global registry for stages and providers with DAG-based ordering.
//!
//! The registry is the central coordination point for all modules. It holds
//! two kinds of typed sub-registries:
//!
//! - [`StageRegistry<C>`] -- ordered pipeline stages for a context type `C`.
//! - [`ProviderRegistry<P>`] -- named providers categorized by a trait type `P`.
//!
//! Both sub-registries are generic. The [`Registry`] provides type erasure
//! so they can be stored in a single container and retrieved by their type
//! at runtime.
//!
//! # How modules use the registry
//!
//! Modules register stages and providers in their
//! [`ModuleLoader::register_stages`](crate::loader::ModuleLoader::register_stages)
//! and [`ModuleLoader::register_providers`](crate::loader::ModuleLoader::register_providers)
//! methods via the [`RegistryBuilder`] fluent API. At runtime, other modules
//! (or the same module) retrieve them through [`Registry::get_stage_registry`]
//! or [`Registry::get_provider_registry`].
//!
//! # Stage ordering
//!
//! Stages declare [`Before`](StageConstraint::Before) /
//! [`After`](StageConstraint::After) constraints relative to other named
//! stages. The [`StageRegistry`] resolves these into a total order using
//! Kahn's algorithm (topological sort). Cycles are detected and cause a
//! panic with a descriptive message.
//!
//! # Example
//!
//! ```ignore
//! use std::sync::Arc;
//! use ferric_core::registry::{Registry, RegistryBuilder, StageConstraint};
//!
//! let registry = Registry::new();
//!
//! // Register stages (typically done via RegistryBuilder in ModuleLoader)
//! registry.register_stage::<MyContext, _>(|| Arc::new(LoggingStage));
//! registry.register_stage::<MyContext, _>(|| Arc::new(AuthStage));
//!
//! // Retrieve and build pipeline
//! if let Some(stages) = registry.get_stage_registry::<MyContext>() {
//!     let pipeline = stages.build_all()?;
//! }
//! ```

use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::RwLock;

/// Factory function for creating provider instances.
///
/// Each call to the factory should produce a fresh provider. This allows
/// thread-local or stateful provider initialization.
pub type ProviderFactory<P> = Arc<dyn Fn() -> Arc<dyn crate::providers::Provider<P>> + Send + Sync>;

/// Why the stages or providers of a build do not fit together.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistryError {
    /// Two stages of one pipeline have this name.
    DuplicateStage(String),
    /// Two providers of one type have this name.
    DuplicateProvider(String),
    /// The stages that have no order, in the order of their names. Some of them may only have to
    /// run after the ones that contradict each other.
    StageCycle(Vec<String>),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateStage(name) => write!(
                f,
                "two modules of this build have a pipeline stage with the name `{name}`"
            ),
            Self::DuplicateProvider(name) => write!(
                f,
                "two modules of this build have a provider of one type with the name `{name}`"
            ),
            Self::StageCycle(names) => write!(
                f,
                "the modules of this build contradict each other about the order of the pipeline \
                 stages {}; build Ferric without one of them",
                names.join(", ")
            ),
        }
    }
}

impl std::error::Error for RegistryError {}

fn first_duplicate<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let mut seen = HashSet::new();
    names.into_iter().find(|name| !seen.insert(*name))
}

/// Entry for a registered provider factory.
///
/// Stores the factory closure alongside the provider's name (obtained by
/// calling the factory once during registration).
pub struct ProviderEntry<P> {
    pub factory: ProviderFactory<P>,
    pub name: String,
}

/// Registry for providers organized by type.
///
/// Each `ProviderRegistry<P>` holds providers that implement
/// [`Provider<P>`](crate::providers::Provider) for the same context type `P`.
/// Providers are looked up by name and can be enumerated.
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferric_core::registry::ProviderRegistry;
///
/// let registry = ProviderRegistry::<MyProviderContext>::new();
/// registry.register(|| Arc::new(CloudProvider));
/// let provider = registry.get("cloud");
/// ```
pub struct ProviderRegistry<P> {
    providers: RwLock<Vec<ProviderEntry<P>>>,
}

impl<P: 'static> Default for ProviderRegistry<P> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<P: 'static> ProviderRegistry<P> {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            providers: RwLock::new(Vec::new()),
        }
    }

    /// Register a provider factory.
    ///
    /// The factory function is called each time the provider is retrieved,
    /// allowing for thread-local or stateful provider initialization.
    pub fn register<F>(&self, factory: F)
    where
        F: Fn() -> Arc<dyn crate::providers::Provider<P>> + Send + Sync + 'static,
    {
        let instance = factory();
        self.providers.write().push(ProviderEntry {
            factory: Arc::new(factory),
            name: instance.name().to_string(),
        });
    }

    /// Get a provider by name.
    ///
    /// Returns the first provider with a matching name, or `None` if not found.
    pub fn get(&self, name: &str) -> Option<Arc<dyn crate::providers::Provider<P>>> {
        self.providers
            .read()
            .iter()
            .find(|entry| entry.name == name)
            .map(|entry| (entry.factory)())
    }

    /// Get all providers in this registry.
    pub fn get_all(&self) -> Vec<Arc<dyn crate::providers::Provider<P>>> {
        let providers = self.providers.read();
        providers.iter().map(|e| (e.factory)()).collect()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.providers.read().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.providers.read().is_empty()
    }
}

trait AnyProviderRegistry: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    fn check(&self) -> Result<(), RegistryError>;
}

struct TypedProviderRegistry<P: 'static> {
    registry: Arc<ProviderRegistry<P>>,
}

impl<P: 'static> AnyProviderRegistry for TypedProviderRegistry<P> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn check(&self) -> Result<(), RegistryError> {
        let providers = self.registry.providers.read();
        first_duplicate(providers.iter().map(|provider| provider.name.as_str()))
            .map_or(Ok(()), |name| {
                Err(RegistryError::DuplicateProvider(name.to_owned()))
            })
    }
}

impl<P: 'static> TypedProviderRegistry<P> {
    #[inline]
    const fn new(registry: Arc<ProviderRegistry<P>>) -> Self {
        Self { registry }
    }

    #[inline]
    fn get_registry(&self) -> Arc<ProviderRegistry<P>> {
        Arc::clone(&self.registry)
    }
}

/// Constraint for ordering stages in execution order.
///
/// Stages declare constraints relative to other named stages. The
/// [`StageRegistry`] resolves these into a total order via topological
/// sort (Kahn's algorithm).
///
/// # Example
///
/// ```ignore
/// // This stage must run after "logging" and before "handler"
/// fn constraints(&self) -> Vec<StageConstraint> {
///     vec![
///         StageConstraint::After("logging".to_string()),
///         StageConstraint::Before("handler".to_string()),
///     ]
/// }
/// ```
#[derive(Clone, Debug)]
pub enum StageConstraint {
    /// This stage must run **before** the named stage.
    Before(String),
    /// This stage must run **after** the named stage.
    After(String),
}

/// Factory function for creating stage instances.
///
/// Each call to the factory should produce a fresh stage. The factory is
/// called when building a pipeline or when checking `is_applicable`.
pub type StageFactory<C> = Arc<dyn Fn() -> Arc<dyn crate::pipeline::Stage<C>> + Send + Sync>;

/// Entry for a registered stage.
///
/// Stores the factory closure, the stage's name, and its ordering
/// constraints. These are extracted from the stage during registration.
pub struct StageEntry<C> {
    pub factory: StageFactory<C>,
    pub name: String,
    pub constraints: Vec<StageConstraint>,
}

/// Registry for pipeline stages with DAG-based topological ordering.
///
/// Stages are registered with [`Before`](StageConstraint::Before) /
/// [`After`](StageConstraint::After) constraints and automatically ordered
/// via topological sort. Use [`build_all`](Self::build_all) to create a
/// [`Pipeline`](crate::pipeline::Pipeline) with all registered stages, or
/// [`build_with_config`](Self::build_with_config) to include only stages
/// that are applicable to a given configuration block.
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferric_core::registry::{StageRegistry, StageConstraint};
///
/// let registry = StageRegistry::<MyContext>::new();
/// registry.register(|| Arc::new(LoggingStage));
/// registry.register(|| Arc::new(AuthStage));
/// let pipeline = registry.build_all()?;
/// ```
pub struct StageRegistry<C> {
    stages: RwLock<Vec<StageEntry<C>>>,
}

impl<C> Default for StageRegistry<C> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<C> StageRegistry<C> {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stages: RwLock::new(Vec::new()),
        }
    }

    /// Register a stage factory.
    ///
    /// The factory runs once here, to read the stage's name and constraints,
    /// and once per stage each time a pipeline is built.
    pub fn register<F>(&self, factory: F)
    where
        F: Fn() -> Arc<dyn crate::pipeline::Stage<C>> + Send + Sync + 'static,
    {
        let factory = Arc::new(factory);
        let stage = factory();
        self.stages.write().push(StageEntry {
            factory,
            name: stage.name().to_string(),
            constraints: stage.constraints(),
        });
    }

    /// The stage factories in the order of the pipeline, which Kahn's algorithm finds from the
    /// `Before` and `After` constraints.
    ///
    /// # Errors
    ///
    /// Returns an error if the constraints contradict each other, or if two stages have one name,
    /// as it is not clear then which of them a constraint means.
    pub fn get_ordered_factories(&self) -> Result<Vec<StageFactory<C>>, RegistryError> {
        let stages = self.stages.read();
        if let Some(name) = first_duplicate(stages.iter().map(|stage| stage.name.as_str())) {
            return Err(RegistryError::DuplicateStage(name.to_owned()));
        }

        let stage_by_name: HashMap<&str, (usize, &StageEntry<C>)> = stages
            .iter()
            .enumerate()
            .map(|(index, stage)| (stage.name.as_str(), (index, stage)))
            .collect();

        let mut successors: Vec<Vec<(usize, &StageEntry<C>)>> = vec![Vec::new(); stages.len()];
        let mut in_degree = vec![0_usize; stages.len()];

        for (index, stage) in stages.iter().enumerate() {
            for constraint in &stage.constraints {
                let (from, to) = match constraint {
                    StageConstraint::Before(other) => {
                        let Some(&other) = stage_by_name.get(other.as_str()) else {
                            continue;
                        };
                        (index, other)
                    }
                    StageConstraint::After(other) => {
                        let Some(&(other_index, _)) = stage_by_name.get(other.as_str()) else {
                            continue;
                        };
                        (other_index, (index, stage))
                    }
                };
                if let Some(edges) = successors.get_mut(from)
                    && let Some(degree) = in_degree.get_mut(to.0)
                    && !edges.iter().any(|&(existing, _)| existing == to.0)
                {
                    edges.push(to);
                    *degree += 1;
                }
            }
        }

        // Kahn's algorithm. The queue is kept sorted by name so the order of
        // unconstrained stages is deterministic.
        let by_name =
            |a: &(usize, &StageEntry<C>), b: &(usize, &StageEntry<C>)| a.1.name.cmp(&b.1.name);
        let mut queue: Vec<(usize, &StageEntry<C>)> = stages
            .iter()
            .enumerate()
            .zip(&in_degree)
            .filter(|&(_, &degree)| degree == 0)
            .map(|(node, _)| node)
            .collect();
        queue.sort_by(by_name);

        let mut factories = Vec::with_capacity(stages.len());
        while let Some((node, stage)) = queue.pop() {
            factories.push(Arc::clone(&stage.factory));
            for &neighbor in successors.get(node).into_iter().flatten() {
                if let Some(degree) = in_degree.get_mut(neighbor.0) {
                    *degree -= 1;
                    if *degree == 0 {
                        queue.push(neighbor);
                        queue.sort_by(by_name);
                    }
                }
            }
        }

        if factories.len() < stages.len() {
            let mut left: Vec<String> = stages
                .iter()
                .zip(&in_degree)
                .filter(|&(_, &degree)| degree > 0)
                .map(|(stage, _)| stage.name.clone())
                .collect();
            left.sort_unstable();
            return Err(RegistryError::StageCycle(left));
        }
        drop(stages);
        Ok(factories)
    }

    /// Build a pipeline with all registered stages in topologically sorted order.
    ///
    /// # Errors
    ///
    /// Fails like [`get_ordered_factories`](Self::get_ordered_factories).
    pub fn build_all(&self) -> Result<crate::pipeline::Pipeline<C>, RegistryError>
    where
        C: 'static,
    {
        self.build_matching(|_| true)
    }

    /// Build a pipeline with only applicable stages based on configuration.
    ///
    /// Each stage factory is instantiated once to call `is_applicable(config)`.
    /// Stages that return `false` are excluded from the pipeline. The remaining
    /// stages are ordered via topological sort.
    ///
    /// # Errors
    ///
    /// Fails like [`get_ordered_factories`](Self::get_ordered_factories).
    pub fn build_with_config(
        &self,
        config: Option<&crate::config::ServerConfigurationBlock>,
    ) -> Result<crate::pipeline::Pipeline<C>, RegistryError>
    where
        C: 'static,
    {
        self.build_matching(|stage| stage.is_applicable(config))
    }

    /// Build a pipeline with only the stages that `include` accepts, ordered
    /// like in [`build_all`](Self::build_all).
    ///
    /// # Errors
    ///
    /// Fails like [`get_ordered_factories`](Self::get_ordered_factories).
    pub fn build_matching(
        &self,
        include: impl Fn(&dyn crate::pipeline::Stage<C>) -> bool,
    ) -> Result<crate::pipeline::Pipeline<C>, RegistryError>
    where
        C: 'static,
    {
        let factories = self.get_ordered_factories()?;

        let mut pipeline = crate::pipeline::Pipeline::new();

        for factory in factories {
            let stage = factory();
            if include(stage.as_ref()) {
                pipeline = pipeline.add_stage(stage);
            }
        }

        Ok(pipeline)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.stages.read().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.stages.read().is_empty()
    }
}

trait AnyStageRegistry: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    fn check(&self) -> Result<(), RegistryError>;
}

struct TypedStageRegistry<C: 'static> {
    registry: Arc<StageRegistry<C>>,
}

impl<C: 'static> AnyStageRegistry for TypedStageRegistry<C> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn check(&self) -> Result<(), RegistryError> {
        self.registry.get_ordered_factories().map(drop)
    }
}

impl<C: 'static> TypedStageRegistry<C> {
    #[inline]
    const fn new(registry: Arc<StageRegistry<C>>) -> Self {
        Self { registry }
    }

    #[inline]
    fn get_registry(&self) -> Arc<StageRegistry<C>> {
        Arc::clone(&self.registry)
    }
}

/// Type-erased container for multiple typed stage and provider registries.
///
/// The [`Registry`] uses `TypeId`-based dispatch to store and retrieve
/// [`StageRegistry<C>`] and [`ProviderRegistry<P>`] instances for different
/// context types. Modules register their stages and providers through the
/// [`RegistryBuilder`] (which wraps a `Registry`) and retrieve them later
/// by specifying the context type.
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferric_core::registry::Registry;
///
/// let registry = Registry::new();
///
/// // Register stages for a context type
/// registry.register_stage::<MyContext, _>(|| Arc::new(LoggingStage));
///
/// // Retrieve the typed registry and build a pipeline
/// if let Some(stages) = registry.get_stage_registry::<MyContext>() {
///     let pipeline = stages.build_all()?;
/// }
/// ```
pub struct Registry {
    stage_registries: RwLock<HashMap<TypeId, Arc<dyn AnyStageRegistry>>>,
    provider_registries: RwLock<HashMap<TypeId, Arc<dyn AnyProviderRegistry>>>,
    shared: RwLock<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl Default for Registry {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            stage_registries: RwLock::new(HashMap::new()),
            provider_registries: RwLock::new(HashMap::new()),
            shared: RwLock::new(HashMap::new()),
        }
    }

    /// Finds the modules of a build that do not fit together.
    ///
    /// # Errors
    ///
    /// Returns an error if two stages or providers of one type have the same name, or if the
    /// constraints of the stages contradict each other.
    pub fn check(&self) -> Result<(), RegistryError> {
        for stages in self.stage_registries.read().values() {
            stages.check()?;
        }
        for providers in self.provider_registries.read().values() {
            providers.check()?;
        }
        Ok(())
    }

    /// The `T` of this registry, which starts with its default value.
    ///
    /// Each start or reload has a registry of its own, so this is for what the
    /// modules and providers of one load have in common.
    #[must_use]
    pub fn shared<T: Any + Send + Sync + Default>(&self) -> Arc<T> {
        let value = Arc::clone(
            self.shared
                .write()
                .entry(TypeId::of::<T>())
                .or_insert_with(|| Arc::new(T::default())),
        );
        // The key is the type of the value.
        value.downcast().unwrap_or_default()
    }

    /// Register a stage for a specific context type.
    ///
    /// The factory is called once during registration to extract the stage's
    /// name and constraints. It is called again each time a pipeline is built.
    ///
    /// If no [`StageRegistry`] exists for this context type, one is created
    /// automatically.
    ///
    /// # Arguments
    ///
    /// * `factory` -- A closure that creates a fresh stage instance.
    ///
    /// # Example
    ///
    /// ```ignore
    /// registry.register_stage::<MyContext, _>(|| Arc::new(LoggingStage));
    /// ```
    pub fn register_stage<C, F>(&self, factory: F)
    where
        C: 'static,
        F: Fn() -> Arc<dyn crate::pipeline::Stage<C>> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<C>();

        let mut registries = self.stage_registries.write();

        if let Some(erased) = registries.get(&type_id)
            && let Some(typed) = erased.as_any().downcast_ref::<TypedStageRegistry<C>>()
        {
            typed.get_registry().register(factory);
            return;
        }

        let registry = Arc::new(StageRegistry::<C>::new());
        registry.register(factory);

        registries.insert(type_id, Arc::new(TypedStageRegistry::new(registry)));
    }

    /// Get the stage registry for a specific context type.
    ///
    /// Returns `None` if no stages have been registered for `C`.
    /// Use this to build pipelines at runtime:
    ///
    /// ```ignore
    /// if let Some(stages) = registry.get_stage_registry::<MyContext>() {
    ///     let pipeline = stages.build_all()?;
    /// }
    /// ```
    pub fn get_stage_registry<C>(&self) -> Option<Arc<StageRegistry<C>>>
    where
        C: 'static,
    {
        let type_id = TypeId::of::<C>();
        let registries = self.stage_registries.read();

        registries.get(&type_id).and_then(|erased| {
            erased
                .as_any()
                .downcast_ref::<TypedStageRegistry<C>>()
                .map(TypedStageRegistry::get_registry)
        })
    }

    /// Register a provider for a specific provider trait type.
    ///
    /// The factory is called once during registration to extract the
    /// provider's name. It is called again each time the provider is
    /// retrieved via [`ProviderRegistry::get`].
    ///
    /// If no [`ProviderRegistry`] exists for this type, one is created
    /// automatically.
    ///
    /// # Arguments
    ///
    /// * `factory` -- A closure that creates a fresh provider instance.
    ///
    /// # Example
    ///
    /// ```ignore
    /// registry.register_provider::<MyContext, _>(|| Arc::new(MyProvider));
    /// ```
    pub fn register_provider<C, F>(&self, factory: F)
    where
        C: 'static,
        F: Fn() -> Arc<dyn crate::providers::Provider<C>> + Send + Sync + 'static,
    {
        let type_id = TypeId::of::<C>();

        let mut registries = self.provider_registries.write();

        if let Some(erased) = registries.get(&type_id)
            && let Some(typed) = erased.as_any().downcast_ref::<TypedProviderRegistry<C>>()
        {
            typed.get_registry().register(factory);
            return;
        }

        let registry = Arc::new(ProviderRegistry::<C>::new());
        registry.register(factory);

        registries.insert(type_id, Arc::new(TypedProviderRegistry::new(registry)));
    }

    /// Get the provider registry for a specific provider trait type.
    ///
    /// Returns `None` if no providers have been registered for `C`.
    ///
    /// ```ignore
    /// if let Some(providers) = registry.get_provider_registry::<MyContext>() {
    ///     let provider = providers.get("my_provider");
    /// }
    /// ```
    pub fn get_provider_registry<C>(&self) -> Option<Arc<ProviderRegistry<C>>>
    where
        C: 'static,
    {
        let type_id = TypeId::of::<C>();
        let registries = self.provider_registries.read();

        registries.get(&type_id).and_then(|erased| {
            erased
                .as_any()
                .downcast_ref::<TypedProviderRegistry<C>>()
                .map(TypedProviderRegistry::get_registry)
        })
    }
}

/// Fluent builder for constructing a [`Registry`].
///
/// The builder wraps an `Arc<Registry>` and provides chainable methods
/// for registering stages and providers. It is passed to
/// [`ModuleLoader::register_stages`](crate::loader::ModuleLoader::register_stages)
/// and [`ModuleLoader::register_providers`](crate::loader::ModuleLoader::register_providers).
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferric_core::registry::RegistryBuilder;
///
/// let registry = RegistryBuilder::new()
///     .with_stage::<MyContext, _>(|| Arc::new(LoggingStage))
///     .with_stage::<MyContext, _>(|| Arc::new(AuthStage))
///     .with_provider::<MyProvider, _>(|| Arc::new(MyCache))
///     .build();
/// ```
pub struct RegistryBuilder {
    registry: Arc<Registry>,
}

impl Default for RegistryBuilder {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryBuilder {
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        let registry = Arc::new(Registry::new());
        Self { registry }
    }

    /// Register a stage for a specific context type.
    ///
    /// The generic type parameter `C` determines which typed
    /// [`StageRegistry`] the stage goes into. The factory closure is
    /// called once to extract metadata and again each time a pipeline is
    /// built.
    #[must_use]
    pub fn with_stage<C, F>(self, factory: F) -> Self
    where
        C: 'static,
        F: Fn() -> Arc<dyn crate::pipeline::Stage<C>> + Send + Sync + 'static,
    {
        self.registry.register_stage::<C, F>(factory);
        self
    }

    /// Register a provider for a specific provider trait type.
    ///
    /// The generic type parameter `C` determines which typed
    /// [`ProviderRegistry`] the provider goes into. The factory closure is
    /// called once to extract the provider's name and again each time the
    /// provider is retrieved.
    #[must_use]
    pub fn with_provider<C, F>(self, factory: F) -> Self
    where
        C: 'static,
        F: Fn() -> Arc<dyn crate::providers::Provider<C>> + Send + Sync + 'static,
    {
        self.registry.register_provider::<C, F>(factory);
        self
    }

    /// Consume the builder and return the finalized [`Registry`].
    ///
    /// The returned `Arc<Registry>` is shared across the server and
    /// passed to [`ModuleLoader::register_modules`](crate::loader::ModuleLoader::register_modules).
    #[inline]
    #[must_use]
    pub fn build(self) -> Arc<Registry> {
        self.registry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{PipelineError, Stage, StageOutcome};
    use async_trait::async_trait;

    #[test]
    fn test_stage_registry_ordering() {
        struct HelloStage;
        #[async_trait(?Send)]
        impl Stage<()> for HelloStage {
            fn name(&self) -> &'static str {
                "hello"
            }
            #[inline]
            async fn run(&self, _ctx: &mut ()) -> Result<StageOutcome, PipelineError> {
                Ok(StageOutcome::Continue)
            }
        }

        struct LoggingStage;
        #[async_trait(?Send)]
        impl Stage<()> for LoggingStage {
            fn name(&self) -> &'static str {
                "logging"
            }
            fn constraints(&self) -> Vec<StageConstraint> {
                vec![StageConstraint::Before("hello".to_string())]
            }
            #[inline]
            async fn run(&self, _ctx: &mut ()) -> Result<StageOutcome, PipelineError> {
                Ok(StageOutcome::Continue)
            }
        }

        struct NotFoundStage;
        #[async_trait(?Send)]
        impl Stage<()> for NotFoundStage {
            fn name(&self) -> &'static str {
                "not_found"
            }
            fn constraints(&self) -> Vec<StageConstraint> {
                vec![StageConstraint::After("hello".to_string())]
            }
            #[inline]
            async fn run(&self, _ctx: &mut ()) -> Result<StageOutcome, PipelineError> {
                Ok(StageOutcome::Continue)
            }
        }

        let registry = StageRegistry::new();
        registry.register(|| Arc::new(HelloStage));
        registry.register(|| Arc::new(LoggingStage));
        registry.register(|| Arc::new(NotFoundStage));

        // Requirement: "logging" runs before "hello", and "not_found" runs
        // after "hello", so the only valid order is logging, hello, not_found.
        assert_eq!(ordered_names(&registry), ["logging", "hello", "not_found"]);
    }

    struct NamedStage(&'static str);

    #[async_trait(?Send)]
    impl Stage<()> for NamedStage {
        fn name(&self) -> &str {
            self.0
        }

        async fn run(&self, _ctx: &mut ()) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    fn ordered_names(registry: &StageRegistry<()>) -> Vec<String> {
        registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect()
    }

    #[test]
    fn unconstrained_order_does_not_depend_on_registration_order() {
        // Requirement: the order of stages without constraints between them
        // is deterministic, so it must not change with registration order.
        let names = ["alpha", "beta", "gamma", "delta"];
        let forward = StageRegistry::new();
        for name in names {
            forward.register(move || Arc::new(NamedStage(name)));
        }
        let backward = StageRegistry::new();
        for name in names.into_iter().rev() {
            backward.register(move || Arc::new(NamedStage(name)));
        }
        let forward_order = ordered_names(&forward);
        assert_eq!(forward_order.len(), names.len());
        assert_eq!(forward_order, ordered_names(&backward));
    }

    struct AfterStage(&'static str, &'static str);

    #[async_trait(?Send)]
    impl Stage<()> for AfterStage {
        fn name(&self) -> &str {
            self.0
        }

        fn constraints(&self) -> Vec<StageConstraint> {
            vec![StageConstraint::After(self.1.to_owned())]
        }

        async fn run(&self, _ctx: &mut ()) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    // Requirement: modules that contradict each other are an error at the start that names their
    // stages, not a crash.
    #[test]
    fn stages_without_an_order_are_an_error() {
        let registry = Registry::new();
        registry.register_stage::<(), _>(|| Arc::new(AfterStage("first", "second")));
        registry.register_stage::<(), _>(|| Arc::new(NamedStage("free")));
        assert_eq!(registry.check(), Ok(()));
        registry.register_stage::<(), _>(|| Arc::new(AfterStage("second", "first")));

        let error = RegistryError::StageCycle(vec!["first".to_owned(), "second".to_owned()]);
        assert_eq!(registry.check(), Err(error.clone()));
        let stages = registry.get_stage_registry::<()>().unwrap();
        assert_eq!(stages.build_all().err(), Some(error));
    }

    struct NamedProvider(&'static str);

    impl<P> crate::providers::Provider<P> for NamedProvider {
        fn name(&self) -> &str {
            self.0
        }

        fn execute(&self, _ctx: &mut P) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
    }

    // Requirement: a name means one stage of a pipeline, or one provider of a type.
    #[test]
    fn a_repeated_name_is_an_error() {
        let registry = Registry::new();
        registry.register_stage::<(), _>(|| Arc::new(NamedStage("same")));
        registry.register_provider::<(), _>(|| Arc::new(NamedProvider("same")));
        registry.register_provider::<u8, _>(|| Arc::new(NamedProvider("same")));
        assert_eq!(registry.check(), Ok(()));

        registry.register_provider::<u8, _>(|| Arc::new(NamedProvider("same")));
        assert_eq!(
            registry.check(),
            Err(RegistryError::DuplicateProvider("same".to_owned()))
        );
        registry.register_stage::<(), _>(|| Arc::new(NamedStage("same")));
        assert_eq!(
            registry.check(),
            Err(RegistryError::DuplicateStage("same".to_owned()))
        );
    }

    // Requirement: what one load remembers is not known to the next one.
    #[test]
    fn a_shared_value_belongs_to_one_registry() {
        let registry = Registry::new();
        *registry.shared::<RwLock<u8>>().write() = 1;
        assert_eq!(*registry.shared::<RwLock<u8>>().read(), 1);
        assert_eq!(*Registry::new().shared::<RwLock<u8>>().read(), 0);
    }
}
