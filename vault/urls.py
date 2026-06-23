"""
URL configuration for the vault app.
"""
from django.urls import path
from . import views

urlpatterns = [
    # Public pages
    path('', views.home_view, name='home'),
    path('register/', views.register_view, name='register'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('generator/', views.generator_page_view, name='password_generator'),

    # Protected pages (require authentication)
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('credentials/add/', views.add_credential_view, name='add_credential'),
    path('credentials/<int:credential_id>/edit/', views.edit_credential_view, name='edit_credential'),
    path('credentials/<int:credential_id>/delete/', views.delete_credential_view, name='delete_credential'),

    # API endpoints (AJAX)
    path('credentials/<int:credential_id>/view-password/', views.view_password_view, name='view_password'),
    path('api/generate-password/', views.generate_password_view, name='generate_password'),
]
