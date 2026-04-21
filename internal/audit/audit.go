package audit

type AuditLog struct {
	Time    string  `json:"time"`
	LogType string  `json:"type"`
	Request Request `json:"request"`
}

type Request struct {
	Operation string  `json:"operation"`
	MountType *string `json:"mount_type"`
	Path      string  `json:"path"`
}

type CreateAuditDeviceRequest struct {
	Type    string             `json:"type"`
	Options AuditDeviceOptions `json:"options"`
}

type AuditDeviceOptions struct {
	Address    string `json:"address"`
	SocketType string `json:"socket_type"`
}
