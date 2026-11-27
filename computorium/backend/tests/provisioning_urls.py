from django.urls import path
from foundation.views import ProvisionUserView, RoleCatalogView

urlpatterns = [
    path("computorium-api/internal/holon/roles/", RoleCatalogView.as_view()),
    path("computorium-api/internal/holon/users/<int:auth_id>/", ProvisionUserView.as_view()),
]
