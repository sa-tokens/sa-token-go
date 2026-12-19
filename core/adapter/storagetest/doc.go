// Package storagetest provides a conformance suite and a fault-injecting
// wrapper for adapter.Storage drivers.
//
// A driver passes the suite by calling Run from one of its own tests:
//
//	func TestConformance(t *testing.T) {
//		storagetest.Run(t, func(t *testing.T) adapter.Storage {
//			return mydriver.New()
//		}, storagetest.Quirks{})
//	}
//
// The suite only writes keys under a random per-test prefix and deletes them
// afterwards, so it is safe to point it at a shared database. It never calls
// Clear.
//
// storagetest 包为 adapter.Storage 驱动提供一致性测试套件和故障注入包装器。
//
// 驱动在自己的测试里调用 Run 即可接入（见上方示例）。套件只会写入带随机前缀的键，
// 并在结束时删除，因此可以指向共享的数据库运行；套件从不调用 Clear。
package storagetest
