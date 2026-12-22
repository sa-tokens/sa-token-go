package manager

import (
	"context"
	"slices"
)

// GetTerminalListByLoginID lists device suffixes; filters by device when provided | 终端列表，可按 device 过滤
func (m *Manager) GetTerminalListByLoginID(ctx context.Context, loginID string, device ...string) ([]string, error) {
	devices, err := m.auth.Devices(ctx, loginID)
	if err != nil || len(device) == 0 || device[0] == "" {
		return devices, err
	}
	return slices.DeleteFunc(devices, func(d string) bool { return d != device[0] }), nil
}

// GetTerminalInfo is an alias of GetTokenInfo | 终端信息（同 TokenInfo）
func (m *Manager) GetTerminalInfo(ctx context.Context, tokenValue string) (*TokenInfo, error) {
	return m.GetTokenInfo(ctx, tokenValue)
}

// GetLoginDeviceType returns device tag from token | 登录设备类型
func (m *Manager) GetLoginDeviceType(ctx context.Context, tokenValue string) (string, error) {
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return "", err
	}
	return info.Device, nil
}

// GetLoginDeviceID returns device id (same as device tag in this implementation) | 登录设备 ID
func (m *Manager) GetLoginDeviceID(ctx context.Context, tokenValue string) (string, error) {
	return m.GetLoginDeviceType(ctx, tokenValue)
}

const trustDeviceIDsKey = "trustDeviceIds"

// IsTrustDeviceID checks Account-Session trustDeviceIds list | 是否信任设备
func (m *Manager) IsTrustDeviceID(ctx context.Context, loginID, deviceID string) bool {
	if loginID == "" || deviceID == "" {
		return false
	}
	sess, err := m.GetSession(ctx, loginID)
	if err != nil || sess == nil {
		return false
	}
	raw, ok := sess.Get(trustDeviceIDsKey)
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case []string:
		if slices.Contains(v, deviceID) {
			return true
		}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s == deviceID {
				return true
			}
		}
	}
	return false
}

// AddTrustDeviceID appends a trusted device id on Account-Session | 添加信任设备
func (m *Manager) AddTrustDeviceID(ctx context.Context, loginID, deviceID string) error {
	sess, err := m.GetSession(ctx, loginID)
	if err != nil || sess == nil {
		return err
	}
	list := []string{}
	if raw, ok := sess.Get(trustDeviceIDsKey); ok {
		switch v := raw.(type) {
		case []string:
			list = v
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					list = append(list, s)
				}
			}
		}
	}
	if slices.Contains(list, deviceID) {
		return nil
	}
	list = append(list, deviceID)
	return sess.Set(ctx, trustDeviceIDsKey, list)
}
