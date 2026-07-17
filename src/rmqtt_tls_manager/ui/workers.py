from PySide6.QtCore import QObject, QRunnable, Signal, Slot


class WorkerSignals(QObject):
    started = Signal()
    progress = Signal(str)
    status = Signal(str)
    success = Signal(object)
    succeeded = Signal(object)
    failure = Signal(str, str)
    failed = Signal(str, str)
    finished = Signal()
    completed = Signal(object)


class OperationWorker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        # PySide must not let QThreadPool delete the C++ QRunnable while Python
        # signal deliveries still reference its QObject signal carrier.
        self.setAutoDelete(False)
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        self.signals.started.emit()
        self.signals.progress.emit("Running OpenSSL operation…")
        self.signals.status.emit("Running OpenSSL operation…")
        try:
            result = self.fn(*self.args, **self.kwargs)
            self.signals.success.emit(result)
            self.signals.succeeded.emit(result)
        except Exception as exc:
            self.signals.failure.emit(str(exc), type(exc).__name__)
            self.signals.failed.emit(str(exc), type(exc).__name__)
        finally:
            self.signals.finished.emit()
            self.signals.completed.emit(self)
