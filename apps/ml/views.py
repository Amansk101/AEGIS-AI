"""Staff-only AI Training Center views (spec §10).

Every view here requires ``is_staff``. Nothing in this module trains on user
submissions: datasets are uploaded deliberately and training is started
explicitly by an administrator.
"""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import user_passes_test
from django.core.paginator import Paginator
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render

from . import registry, services
from .constants import (
    IMPLEMENTED_MODALITIES,
    DatasetStatus,
    ModelStatus,
    ModelType,
    TrainingStatus,
)
from .forms import DatasetUploadForm, TrainingForm
from .models import Dataset, MLModel, TrainingJob
from .training import TrainingError

staff_required = user_passes_test(
    lambda user: bool(user.is_authenticated and user.is_staff),
    login_url="accounts:login",
)


# --------------------------------------------------------------------------- #
# Overview
# --------------------------------------------------------------------------- #
@staff_required
def training_center(request):
    from .inference import active_summary

    overview = services.training_overview()
    context = {
        **overview,
        "modality_status": active_summary(),
        "activation_thresholds": registry.activation_thresholds(),
        "implemented_modalities": sorted(IMPLEMENTED_MODALITIES),
    }
    return render(request, "ml/training_center.html", context)


# --------------------------------------------------------------------------- #
# Datasets
# --------------------------------------------------------------------------- #
@staff_required
def dataset_list(request):
    if request.method == "POST":
        form = DatasetUploadForm(request.POST, request.FILES)
        if form.is_valid():
            data = form.cleaned_data
            try:
                dataset = services.create_dataset(
                    name=data["name"],
                    modality=data["modality"],
                    upload=data["file"],
                    version=data["version"],
                    description=data["description"],
                    source=data["source"],
                    license=data["license"],
                    collection_date=data["collection_date"],
                    labeling_method=data["labeling_method"],
                    intended_use=data["intended_use"],
                    known_limitations=data["known_limitations"],
                    text_column=data["text_column"],
                    label_column=data["label_column"],
                    default_label=data["default_label"],
                    created_by=request.user,
                )
            except services.DatasetServiceError as exc:
                messages.error(request, str(exc))
            else:
                if dataset.status == DatasetStatus.READY:
                    messages.success(
                        request,
                        f"Dataset '{dataset.name} {dataset.version}' imported: "
                        f"{dataset.stats.get('trainable_records', 0)} trainable records.",
                    )
                else:
                    messages.warning(
                        request,
                        f"Dataset uploaded but import failed: {dataset.error_log or 'no valid records'}.",
                    )
                return redirect("ml:dataset_detail", pk=dataset.pk)
        else:
            messages.error(request, "Please correct the errors in the upload form.")
    else:
        form = DatasetUploadForm()

    datasets = Dataset.objects.select_related("created_by").annotate(
        model_count=Count("models", distinct=True)
    )
    return render(
        request,
        "ml/dataset_list.html",
        {"form": form, "datasets": datasets},
    )


@staff_required
def dataset_detail(request, pk: int):
    dataset = get_object_or_404(Dataset, pk=pk)
    distribution = (dataset.stats or {}).get("class_distribution", {})
    records = dataset.records.all()[:200]
    models = dataset.models.order_by("-created_at")[:20]
    context = {
        "dataset": dataset,
        "distribution": distribution,
        "records": records,
        "models": models,
        "total_records": dataset.record_count,
        "chart": {
            "labels": list(distribution.keys()),
            "values": list(distribution.values()),
        },
    }
    return render(request, "ml/dataset_detail.html", context)


@staff_required
def dataset_reimport(request, pk: int):
    dataset = get_object_or_404(Dataset, pk=pk)
    if request.method != "POST":
        return redirect("ml:dataset_detail", pk=pk)
    services.import_and_record(dataset, actor=request.user)
    if dataset.status == DatasetStatus.READY:
        messages.success(request, "Dataset re-imported successfully.")
    else:
        messages.warning(request, f"Re-import failed: {dataset.error_log or 'no valid records'}.")
    return redirect("ml:dataset_detail", pk=pk)


@staff_required
def dataset_archive(request, pk: int):
    dataset = get_object_or_404(Dataset, pk=pk)
    if request.method == "POST":
        dataset.is_archived = not dataset.is_archived
        dataset.save(update_fields=["is_archived", "updated_at"])
        messages.success(request, "Dataset archived." if dataset.is_archived else "Dataset restored.")
    return redirect("ml:dataset_detail", pk=pk)


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #
@staff_required
def start_training(request):
    if request.method == "POST":
        form = TrainingForm(request.POST)
        if form.is_valid():
            data = form.cleaned_data
            try:
                job = services.run_training(
                    dataset=data["dataset"],
                    model_type=data["model_type"],
                    test_size=data["test_size"],
                    seed=data["seed"],
                    model_name=data["model_name"],
                    version=data["model_version"],
                    changelog=data["changelog"],
                    auto_activate=data["auto_activate"],
                    actor=request.user,
                )
            except TrainingError as exc:
                messages.error(request, f"Training could not start: {exc}")
            else:
                if job.status == TrainingStatus.COMPLETED:
                    messages.success(
                        request,
                        f"Training completed: {job.model.name} {job.model.version} "
                        f"(F1 {job.model.metrics.get('f1')}).",
                    )
                else:
                    messages.error(request, f"Training failed: {job.error}")
                return redirect("ml:job_detail", pk=job.pk)
    else:
        form = TrainingForm()

    recent = TrainingJob.objects.select_related("dataset", "model")[:8]
    return render(request, "ml/training_form.html", {"form": form, "recent": recent})


@staff_required
def job_list(request):
    jobs = TrainingJob.objects.select_related("dataset", "model", "executed_by")
    paginator = Paginator(jobs, 25)
    page = paginator.get_page(request.GET.get("page"))
    return render(request, "ml/job_list.html", {"page_obj": page, "jobs": page.object_list})


@staff_required
def job_detail(request, pk: int):
    job = get_object_or_404(TrainingJob.objects.select_related("dataset", "model"), pk=pk)
    return render(request, "ml/job_detail.html", {"job": job})


# --------------------------------------------------------------------------- #
# Models / registry
# --------------------------------------------------------------------------- #
@staff_required
def model_list(request):
    models = MLModel.objects.select_related("dataset", "created_by")
    return render(
        request,
        "ml/model_list.html",
        {"models": models, "activation_thresholds": registry.activation_thresholds()},
    )


@staff_required
def model_detail(request, pk: int):
    model = get_object_or_404(MLModel, pk=pk)
    return render(
        request,
        "ml/model_detail.html",
        {
            "model": model,
            "blocks": registry.activation_blocks(model),
            "thresholds": registry.activation_thresholds(),
            "artifact_ok": registry.artifact_available(model),
        },
    )


def _post_only_redirect(request, fallback="ml:model_list"):
    if request.method != "POST":
        return redirect(fallback)
    return None


@staff_required
def model_activate(request, pk: int):
    model = get_object_or_404(MLModel, pk=pk)
    guard = _post_only_redirect(request)
    if guard:
        return guard
    force = request.POST.get("force") == "1" and request.user.is_superuser
    try:
        services.activate_model(model, actor=request.user, force=force)
    except registry.RegistryError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"{model.name} {model.version} is now active.")
    return redirect("ml:model_detail", pk=pk)


@staff_required
def model_deactivate(request, pk: int):
    model = get_object_or_404(MLModel, pk=pk)
    guard = _post_only_redirect(request)
    if guard:
        return guard
    services.deactivate_model(model, actor=request.user)
    messages.success(request, f"{model.name} {model.version} deactivated.")
    return redirect("ml:model_detail", pk=pk)


@staff_required
def model_rollback(request, pk: int):
    model = get_object_or_404(MLModel, pk=pk)
    guard = _post_only_redirect(request)
    if guard:
        return guard
    try:
        rolled = services.rollback_model(model.modality, actor=request.user)
    except registry.RegistryError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"Rolled back {model.modality} to {rolled.name} {rolled.version}.")
    return redirect("ml:model_list")


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
@staff_required
def model_evaluation(request):
    active = list(MLModel.objects.filter(status=ModelStatus.ACTIVE).select_related("dataset"))
    candidates = list(
        MLModel.objects.filter(status=ModelStatus.CANDIDATE).select_related("dataset")[:50]
    )
    comparison = []
    for model in active + candidates:
        metrics = model.metrics or {}
        comparison.append(
            {
                "model": model,
                "accuracy": metrics.get("accuracy"),
                "precision": metrics.get("precision"),
                "recall": metrics.get("recall"),
                "f1": metrics.get("f1"),
                "roc_auc": metrics.get("roc_auc"),
                "pr_auc": metrics.get("pr_auc"),
                "false_positive_rate": metrics.get("false_positive_rate"),
                "confusion_matrix": metrics.get("confusion_matrix", {}),
                "blocks": registry.activation_blocks(model),
            }
        )
    return render(
        request,
        "ml/evaluation.html",
        {
            "comparison": comparison,
            "thresholds": registry.activation_thresholds(),
            "model_types": list(ModelType.choices),
        },
    )
