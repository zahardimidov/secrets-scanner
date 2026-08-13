package output

const (
	RiskHigh   = "high"
	RiskMedium = "medium"
	RiskLow    = "low"
)

type TypeMeta struct {
	TypeName    string
	Risk        string
	BadgeClass  string
	Remediation string
}

var TypeMetadata = []TypeMeta{
	{TypeName: "AWS Access Key", Risk: RiskMedium, BadgeClass: "aws", Remediation: "Удалите ключ из кода. Создайте нового IAM пользователя/ключ в AWS Console, сохраните в переменные окружения (AWS_ACCESS_KEY_ID) или в систему управления секретами (HashiCorp Vault, AWS Secrets Manager). Отзовите скомпрометированный ключ."},
	{TypeName: "AWS Secret Key", Risk: RiskHigh, BadgeClass: "aws", Remediation: "Немедленно отзовите ключ в IAM. Создайте новый секретный ключ, храните только в env (AWS_SECRET_ACCESS_KEY) или в секрет-менеджере. Никогда не коммитьте в репозиторий."},
	{TypeName: "GitHub Token", Risk: RiskMedium, BadgeClass: "github", Remediation: "Отзовите токен: GitHub → Settings → Developer settings → Personal access tokens. Создайте новый с минимальными правами. Используйте переменные окружения (GITHUB_TOKEN) или GitHub Actions secrets."},
	{TypeName: "Slack Token", Risk: RiskMedium, BadgeClass: "slack", Remediation: "Отзовите токен в api.slack.com/apps. Создайте новый токен, храните в env или в секрет-менеджере (Vault, 1Password, Doppler)."},
	{TypeName: "Private Key", Risk: RiskHigh, BadgeClass: "key", Remediation: "Сгенерируйте новую пару ключей. Старый приватный ключ считайте скомпрометированным. Храните ключи в защищённом хранилище (HSM, Vault, env для CI), не в коде."},
	{TypeName: "Database Connection String", Risk: RiskHigh, BadgeClass: "db", Remediation: "Смените пароль БД и удалите строку из кода. Используйте переменные окружения или секрет-менеджер (Vault, AWS RDS + IAM auth). Ограничьте доступ по сети и права пользователя."},
	{TypeName: "JWT Token", Risk: RiskMedium, BadgeClass: "jwt", Remediation: "Не храните JWT в коде. Выдавайте токены через auth-сервис при логине. Храните секрет подписи (JWT secret) в env или секрет-менеджере, ротируйте при утечке."},
	{TypeName: "Google API Key", Risk: RiskMedium, BadgeClass: "google", Remediation: "Ограничьте ключ в Google Cloud Console (API restrictions, referrer). Предпочтительно использовать сервисный аккаунт и env/секреты. Отзовите скомпрометированный ключ и создайте новый."},
	{TypeName: "Generic API Key", Risk: RiskLow, BadgeClass: "generic", Remediation: "Перенесите ключ в переменные окружения или в систему управления секретами (Vault, Doppler, 1Password). Отзовите старый ключ у провайдера и создайте новый."},
	{TypeName: "Password", Risk: RiskHigh, BadgeClass: "password", Remediation: "Смените пароль немедленно. Не храните пароли в коде — используйте env, секрет-менеджер или интеграцию с IdP (OAuth, LDAP). Включите 2FA где возможно."},
	{TypeName: "Base64 Encoded Secret", Risk: RiskMedium, BadgeClass: "generic", Remediation: "Декодируйте строку и определите её содержимое. Если это ключ или пароль — отзовите его и перенесите в переменные окружения или систему управления секретами (Vault, AWS Secrets Manager). Не храните закодированные секреты в коде."},
}

var typeMetaMap = func() map[string]TypeMeta {
	m := make(map[string]TypeMeta, len(TypeMetadata))
	for _, meta := range TypeMetadata {
		m[meta.TypeName] = meta
	}
	return m
}()

func RiskForType(typeName string) string {
	if meta, ok := typeMetaMap[typeName]; ok {
		return meta.Risk
	}
	return RiskLow
}

func BadgeClassForType(typeName string) string {
	if meta, ok := typeMetaMap[typeName]; ok {
		return meta.BadgeClass
	}
	return "generic"
}

func RiskLabel(risk string) string {
	switch risk {
	case RiskHigh:
		return "Высокий"
	case RiskMedium:
		return "Средний"
	case RiskLow:
		return "Низкий"
	default:
		return "Низкий"
	}
}

func RemediationForType(typeName string) string {
	if meta, ok := typeMetaMap[typeName]; ok {
		return meta.Remediation
	}
	return "Перенесите секрет в переменные окружения или в систему управления секретами (HashiCorp Vault, Doppler, 1Password). Отзовите скомпрометированное значение у провайдера."
}
