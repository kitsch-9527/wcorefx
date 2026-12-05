//go:build windows

package winapi

// wevtapi.dll procedures.
var (
	ProcEvtClose                 = NewProc("wevtapi.dll", "EvtClose")
	ProcEvtCreateBookmark        = NewProc("wevtapi.dll", "EvtCreateBookmark")
	ProcEvtCreateRenderContext   = NewProc("wevtapi.dll", "EvtCreateRenderContext")
	ProcEvtExportLog             = NewProc("wevtapi.dll", "EvtExportLog")
	ProcEvtFormatMessage         = NewProc("wevtapi.dll", "EvtFormatMessage")
	ProcEvtNext                  = NewProc("wevtapi.dll", "EvtNext")
	ProcEvtNextChannelPath       = NewProc("wevtapi.dll", "EvtNextChannelPath")
	ProcEvtNextPublisherId       = NewProc("wevtapi.dll", "EvtNextPublisherId")
	ProcEvtOpenChannelEnum       = NewProc("wevtapi.dll", "EvtOpenChannelEnum")
	ProcEvtOpenLog               = NewProc("wevtapi.dll", "EvtOpenLog")
	ProcEvtOpenPublisherEnum     = NewProc("wevtapi.dll", "EvtOpenPublisherEnum")
	ProcEvtOpenPublisherMetadata = NewProc("wevtapi.dll", "EvtOpenPublisherMetadata")
	ProcEvtQuery                 = NewProc("wevtapi.dll", "EvtQuery")
	ProcEvtRender                = NewProc("wevtapi.dll", "EvtRender")
	ProcEvtSubscribe             = NewProc("wevtapi.dll", "EvtSubscribe")
)
