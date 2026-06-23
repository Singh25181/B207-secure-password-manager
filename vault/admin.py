from django.contrib import admin
from .models import Credential


@admin.register(Credential)
class CredentialAdmin(admin.ModelAdmin):
    list_display = ('website', 'username', 'user', 'created_at', 'updated_at')
    list_filter = ('user', 'created_at')
    search_fields = ('website', 'username')
    readonly_fields = ('encrypted_password', 'created_at', 'updated_at')
