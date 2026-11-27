import django.contrib.postgres.constraints
import django.contrib.postgres.operations
import django.db.models.deletion
import django.db.models.functions.text
import django.utils.timezone
import foundation.models
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
    ]

    operations = [
        django.contrib.postgres.operations.BtreeGistExtension(),
        migrations.CreateModel(
            name='Course',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('code', models.CharField(max_length=64, unique=True)),
                ('title', models.CharField(max_length=255)),
                ('description', models.TextField(blank=True)),
                ('status', models.CharField(choices=[('active', 'Active'), ('retired', 'Retired')], default='active', max_length=16)),
            ],
            options={
                'abstract': False,
                'constraints': [models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='course_revision_positive'), models.CheckConstraint(condition=models.Q(('code', django.db.models.functions.text.Upper(django.db.models.functions.text.Trim('code'))), ('code__regex', '^[A-Z][A-Z0-9_-]{0,63}$')), name='course_code_canonical'), models.CheckConstraint(condition=models.Q(('status__in', ['active', 'retired'])), name='course_status_valid')],
            },
        ),
        migrations.CreateModel(
            name='CourseOffering',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('academic_year', models.PositiveIntegerField()),
                ('term', models.CharField(max_length=32)),
                ('delivery_key', models.CharField(default='main', max_length=64)),
                ('starts_at', models.DateTimeField()),
                ('ends_at', models.DateTimeField()),
                ('timezone', models.CharField(max_length=64, validators=[foundation.models.validate_timezone])),
                ('status', models.CharField(choices=[('planned', 'Planned'), ('active', 'Active'), ('closed', 'Closed'), ('archived', 'Archived')], default='planned', max_length=16)),
                ('course', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='offerings', to='foundation.course')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='Principal',
            fields=[
                ('auth_user_id', models.PositiveBigIntegerField(primary_key=True, serialize=False)),
                ('normalized_email', models.EmailField(max_length=254)),
                ('display_name', models.CharField(max_length=255)),
                ('local_active', models.BooleanField(default=True)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={
                'constraints': [models.CheckConstraint(condition=models.Q(('auth_user_id__gt', 0)), name='principal_positive_auth_id'), models.CheckConstraint(condition=models.Q(('normalized_email', django.db.models.functions.text.Lower(django.db.models.functions.text.Trim('normalized_email')))), name='principal_normalized_email'), models.UniqueConstraint(django.db.models.functions.text.Lower('normalized_email'), name='principal_email_unique')],
            },
        ),
        migrations.CreateModel(
            name='Enrollment',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('status', models.CharField(choices=[('invited', 'Invited'), ('active', 'Active'), ('suspended', 'Suspended'), ('withdrawn', 'Withdrawn'), ('completed', 'Completed')], default='invited', max_length=16)),
                ('admitted_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('offering', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='enrollments', to='foundation.courseoffering')),
                ('principal', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='enrollments', to='foundation.principal')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='CourseAdministration',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('valid_from', models.DateTimeField(default=django.utils.timezone.now)),
                ('valid_until', models.DateTimeField(blank=True, null=True)),
                ('revoked_at', models.DateTimeField(blank=True, null=True)),
                ('course', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='administrators', to='foundation.course')),
                ('principal', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='course_administrations', to='foundation.principal')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='AuditEvent',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('operator', models.CharField(blank=True, max_length=128)),
                ('machine_actor', models.CharField(blank=True, max_length=64)),
                ('action', models.CharField(max_length=128)),
                ('target_type', models.CharField(max_length=64)),
                ('target_id', models.CharField(max_length=128)),
                ('reason', models.TextField(blank=True)),
                ('changes', models.JSONField(default=dict)),
                ('course', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, to='foundation.course')),
                ('offering', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, to='foundation.courseoffering')),
                ('actor', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, to='foundation.principal')),
            ],
        ),
        migrations.CreateModel(
            name='Section',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('code', models.CharField(max_length=32)),
                ('title', models.CharField(max_length=255)),
                ('status', models.CharField(choices=[('active', 'Active'), ('closed', 'Closed')], default='active', max_length=16)),
                ('offering', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='sections', to='foundation.courseoffering')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='EnrollmentPeriod',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('status', models.CharField(choices=[('active', 'Active'), ('suspended', 'Suspended'), ('withdrawn', 'Withdrawn'), ('completed', 'Completed')], max_length=16)),
                ('valid_from', models.DateTimeField()),
                ('valid_until', models.DateTimeField(blank=True, null=True)),
                ('reason', models.TextField()),
                ('enrollment', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='periods', to='foundation.enrollment')),
                ('offering', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, to='foundation.courseoffering')),
                ('actor', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='recorded_enrollment_periods', to='foundation.principal')),
                ('section', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, to='foundation.section')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='ServiceMembership',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('role', models.CharField(choices=[('participant', 'Participant'), ('educator', 'Educator'), ('service_admin', 'Service administrator')], max_length=32)),
                ('status', models.CharField(choices=[('active', 'Active'), ('disabled', 'Disabled')], default='active', max_length=16)),
                ('provisioned_by', models.CharField(max_length=64)),
                ('principal', models.OneToOneField(on_delete=django.db.models.deletion.PROTECT, related_name='membership', to='foundation.principal')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='TeachingAssignment',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('revision', models.PositiveIntegerField(default=1)),
                ('role', models.CharField(choices=[('instructor', 'Instructor'), ('grader', 'Grader'), ('teaching_assistant', 'Teaching Assistant')], max_length=32)),
                ('valid_from', models.DateTimeField(default=django.utils.timezone.now)),
                ('valid_until', models.DateTimeField(blank=True, null=True)),
                ('revoked_at', models.DateTimeField(blank=True, null=True)),
                ('offering', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='teaching_assignments', to='foundation.courseoffering')),
                ('principal', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='teaching_assignments', to='foundation.principal')),
                ('section', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, to='foundation.section')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.AddConstraint(
            model_name='courseoffering',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='courseoffering_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='courseoffering',
            constraint=models.UniqueConstraint(fields=('course', 'academic_year', 'term', 'delivery_key'), name='offering_delivery_unique'),
        ),
        migrations.AddConstraint(
            model_name='courseoffering',
            constraint=models.CheckConstraint(condition=models.Q(('ends_at__gt', models.F('starts_at'))), name='offering_time_order'),
        ),
        migrations.AddConstraint(
            model_name='courseoffering',
            constraint=models.CheckConstraint(condition=models.Q(('academic_year__gte', 1900), ('academic_year__lte', 2200)), name='offering_year_valid'),
        ),
        migrations.AddConstraint(
            model_name='courseoffering',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['planned', 'active', 'closed', 'archived'])), name='offering_status_valid'),
        ),
        migrations.AddConstraint(
            model_name='enrollment',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='enrollment_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='enrollment',
            constraint=models.UniqueConstraint(fields=('principal', 'offering'), name='enrollment_person_offering_unique'),
        ),
        migrations.AddConstraint(
            model_name='enrollment',
            constraint=models.UniqueConstraint(fields=('id', 'offering'), name='enrollment_scope_unique'),
        ),
        migrations.AddConstraint(
            model_name='enrollment',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['invited', 'active', 'suspended', 'withdrawn', 'completed'])), name='enrollment_status_valid'),
        ),
        migrations.AddConstraint(
            model_name='courseadministration',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='courseadministration_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='courseadministration',
            constraint=models.CheckConstraint(condition=models.Q(('valid_until__isnull', True), ('valid_until__gt', models.F('valid_from')), _connector='OR'), name='course_admin_time_order'),
        ),
        migrations.AddConstraint(
            model_name='courseadministration',
            constraint=django.contrib.postgres.constraints.ExclusionConstraint(condition=models.Q(('revoked_at__isnull', True)), expressions=[('course', '='), ('principal', '='), (foundation.models.TimeRange('valid_from', 'valid_until', models.Value('[)')), '&&')], name='course_admin_no_overlap'),
        ),
        migrations.AddConstraint(
            model_name='auditevent',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('actor__isnull', False), ('machine_actor', ''), ('operator', '')), models.Q(('actor__isnull', True), ('machine_actor', ''), models.Q(('operator', ''), _negated=True)), models.Q(('actor__isnull', True), ('operator', ''), models.Q(('machine_actor', ''), _negated=True)), _connector='OR'), name='audit_exactly_one_actor'),
        ),
        migrations.AddConstraint(
            model_name='section',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='section_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='section',
            constraint=models.UniqueConstraint(fields=('offering', 'code'), name='section_code_unique'),
        ),
        migrations.AddConstraint(
            model_name='section',
            constraint=models.UniqueConstraint(fields=('id', 'offering'), name='section_scope_unique'),
        ),
        migrations.AddConstraint(
            model_name='section',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['active', 'closed'])), name='section_status_valid'),
        ),
        migrations.AddIndex(
            model_name='enrollmentperiod',
            index=models.Index(fields=['offering', 'section', 'status'], name='period_scope_status_idx'),
        ),
        migrations.AddConstraint(
            model_name='enrollmentperiod',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='enrollmentperiod_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='enrollmentperiod',
            constraint=models.CheckConstraint(condition=models.Q(('valid_until__isnull', True), ('valid_until__gt', models.F('valid_from')), _connector='OR'), name='enrollment_period_time_order'),
        ),
        migrations.AddConstraint(
            model_name='enrollmentperiod',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['active', 'suspended', 'withdrawn', 'completed'])), name='enrollment_period_status_valid'),
        ),
        migrations.AddConstraint(
            model_name='enrollmentperiod',
            constraint=models.UniqueConstraint(condition=models.Q(('valid_until__isnull', True)), fields=('enrollment',), name='enrollment_one_open_period'),
        ),
        migrations.AddConstraint(
            model_name='enrollmentperiod',
            constraint=django.contrib.postgres.constraints.ExclusionConstraint(expressions=[('enrollment', '='), (foundation.models.TimeRange('valid_from', 'valid_until', models.Value('[)')), '&&')], name='enrollment_period_no_overlap'),
        ),
        migrations.AddConstraint(
            model_name='servicemembership',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='servicemembership_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='servicemembership',
            constraint=models.CheckConstraint(condition=models.Q(('role__in', ['participant', 'educator', 'service_admin'])), name='membership_role_valid'),
        ),
        migrations.AddConstraint(
            model_name='servicemembership',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['active', 'disabled'])), name='membership_status_valid'),
        ),
        migrations.AddIndex(
            model_name='teachingassignment',
            index=models.Index(fields=['offering', 'section', 'role'], name='teaching_scope_role_idx'),
        ),
        migrations.AddConstraint(
            model_name='teachingassignment',
            constraint=models.CheckConstraint(condition=models.Q(('revision__gte', 1)), name='teachingassignment_revision_positive'),
        ),
        migrations.AddConstraint(
            model_name='teachingassignment',
            constraint=models.CheckConstraint(condition=models.Q(('valid_until__isnull', True), ('valid_until__gt', models.F('valid_from')), _connector='OR'), name='teaching_time_order'),
        ),
        migrations.AddConstraint(
            model_name='teachingassignment',
            constraint=models.CheckConstraint(condition=models.Q(('role__in', ['instructor', 'grader', 'teaching_assistant'])), name='teaching_role_valid'),
        ),
        migrations.AddConstraint(
            model_name='teachingassignment',
            constraint=models.UniqueConstraint(condition=models.Q(('revoked_at__isnull', True), ('section__isnull', True), ('valid_until__isnull', True)), fields=('principal', 'offering', 'role'), name='teaching_whole_offering_unique'),
        ),
        migrations.AddConstraint(
            model_name='teachingassignment',
            constraint=models.UniqueConstraint(condition=models.Q(('revoked_at__isnull', True), ('section__isnull', False), ('valid_until__isnull', True)), fields=('principal', 'offering', 'section', 'role'), name='teaching_section_unique'),
        ),
    ]
