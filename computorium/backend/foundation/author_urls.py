from django.urls import path

from . import author_api as v
from . import outcome_api as o


def author_patterns(prefix):
    root=f"{prefix}authoring/"
    library=f"{root}curricula/<uuid:curriculum_id>/"
    course=f"{root}courses/<uuid:course_id>/curricula/<uuid:curriculum_id>/"
    urls=[path(root+"curricula/",v.CurriculaView.as_view()),path(root+"courses/",v.AuthorCoursesView.as_view()),
        path(library+"grants/",v.GrantsView.as_view()),path(library+"grants/<uuid:resource_id>/revoke/",v.GrantRevokeView.as_view()),path(library+"validate-question/",v.ValidateQuestionView.as_view()),
        path(course+"approvals/",v.ApprovalsView.as_view()),path(course+"approvals/<uuid:resource_id>/revoke/",v.ApprovalRevokeView.as_view())]
    composition=course+"compositions/<uuid:resource_id>/"
    urls += [path(composition+"outcomes/",o.OutcomeListView.as_view()),path(composition+"outcomes/<uuid:outcome_id>/",o.OutcomeDetailView.as_view()),
        path(composition+"outcome-remove/",o.OutcomeRemoveView.as_view()),path(composition+"outcome-order/",o.OutcomeReorderView.as_view()),
        path(composition+"mappings/",o.MappingListView.as_view()),path(composition+"mapping-remove/",o.MappingRemoveView.as_view()),path(composition+"coverage/",o.CoverageView.as_view())]
    for kind in ("questions","assessments","resources","compositions"):
        base=(course if kind=="compositions" else library)+kind+"/"
        urls.extend([path(base,v.VersionsView.as_view(),{"kind":kind}),path(base+"<uuid:resource_id>/",v.VersionView.as_view(),{"kind":kind})])
        for operation in ("publish","clone","retire"):
            urls.append(path(base+f"<uuid:resource_id>/{operation}/",v.VersionActionView.as_view(),{"kind":kind,"operation":operation}))
        if kind in ("questions","assessments"):
            urls.append(path(course+f"{kind}/<uuid:resource_id>/marking/",v.MarkingView.as_view(),{"kind":kind}))
    return urls
