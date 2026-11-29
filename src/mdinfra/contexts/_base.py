"""Shared lifecycle for host-local deployment plans."""

from abc import ABC, abstractmethod
from contextlib import AbstractContextManager
from gettext import gettext as _
from types import TracebackType
from typing import Self

from pyinfra.api.host import Host
from pyinfra.context import ctx_host


class DeployContext[Fragment](ABC):
    """Collect a plan for one host and schedule it when the body succeeds."""

    _name: str

    def __init__(self) -> None:
        """Start with an empty plan that is not open yet."""
        self._host: Host
        self._entered = False
        self._closed = False
        self._fragments: dict[str, Fragment] = {}

    @property
    def _active_key(self) -> str:
        return f"_mdinfra_{self._name}_active"

    @property
    def _deploy_name(self) -> str:
        """Return the Pyinfra deploy label, which defaults to the context name."""
        return self._name

    def __enter__(self) -> Self:
        """Open the context for the current host."""
        if self._entered:
            raise RuntimeError(
                _("This {name} context was already entered").format(name=self._name)
            )
        current: Host = ctx_host.get()  # type: ignore[no-untyped-call]
        if getattr(current.data, self._active_key, False):
            raise RuntimeError(
                _("A {name} context is already active for this host").format(
                    name=self._name
                )
            )
        self._host = current
        self._entered = True
        setattr(current.data, self._active_key, True)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the context and schedule its operations after a successful body."""
        self._closed = True
        try:
            if exc_type is None:
                self._schedule()
        finally:
            setattr(self._host.data, self._active_key, False)

    def _schedule(self) -> None:
        with self._deploy_scope(self._deploy_name):
            self._finalise()

    def _deploy_scope(
        self, name: str, *, in_deploy: bool = False
    ) -> AbstractContextManager[None]:
        # Do not inherit deployment-wide conditions or ignore failures.
        return self._host.deploy(
            name=name,
            kwargs={  # type: ignore[arg-type]
                "_ignore_errors": False,
                "_continue_on_error": False,
                "_if": [],
            },
            data={},
            in_deploy=in_deploy,
        )

    def _require_open(self) -> None:
        if not self._entered or self._closed:
            raise RuntimeError(
                _("The {name} context is closed").format(name=self._name)
            )
        if ctx_host.get() is not self._host:  # type: ignore[no-untyped-call]
            raise RuntimeError(
                _("The {name} context belongs to another host").format(name=self._name)
            )

    def _register(self, identifier: str, fragment: Fragment) -> None:
        previous = self._fragments.get(identifier)
        if previous is not None and previous != fragment:
            raise ValueError(
                _("The {name} request has conflicting uses").format(name=self._name)
                + f": {identifier!r}"
            )
        self._fragments[identifier] = fragment

    @abstractmethod
    def _finalise(self) -> None:
        """Schedule operations for the collected plan."""
