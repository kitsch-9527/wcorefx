//go:build windows

package winapi

// wevtapi.dll procedures.
var (
	ProcEvtClearLog                     = NewProc("wevtapi.dll", "EvtClearLog")
	ProcEvtClose                        = NewProc("wevtapi.dll", "EvtClose")
	ProcEvtCreateBookmark               = NewProc("wevtapi.dll", "EvtCreateBookmark")
	ProcEvtCreateRenderContext          = NewProc("wevtapi.dll", "EvtCreateRenderContext")
	ProcEvtExportLog                    = NewProc("wevtapi.dll", "EvtExportLog")
	ProcEvtFormatMessage                = NewProc("wevtapi.dll", "EvtFormatMessage")
	ProcEvtGetEventMetadataProperty     = NewProc("wevtapi.dll", "EvtGetEventMetadataProperty")
	ProcEvtGetObjectArrayProperty       = NewProc("wevtapi.dll", "EvtGetObjectArrayProperty")
	ProcEvtGetObjectArraySize           = NewProc("wevtapi.dll", "EvtGetObjectArraySize")
	ProcEvtGetPublisherMetadataProperty = NewProc("wevtapi.dll", "EvtGetPublisherMetadataProperty")
	ProcEvtNext                         = NewProc("wevtapi.dll", "EvtNext")
	ProcEvtNextChannelPath              = NewProc("wevtapi.dll", "EvtNextChannelPath")
	ProcEvtNextEventMetadata            = NewProc("wevtapi.dll", "EvtNextEventMetadata")
	ProcEvtNextPublisherId              = NewProc("wevtapi.dll", "EvtNextPublisherId")
	ProcEvtOpenChannelEnum              = NewProc("wevtapi.dll", "EvtOpenChannelEnum")
	ProcEvtOpenEventMetadataEnum        = NewProc("wevtapi.dll", "EvtOpenEventMetadataEnum")
	ProcEvtOpenLog                      = NewProc("wevtapi.dll", "EvtOpenLog")
	ProcEvtOpenPublisherEnum            = NewProc("wevtapi.dll", "EvtOpenPublisherEnum")
	ProcEvtOpenPublisherMetadata        = NewProc("wevtapi.dll", "EvtOpenPublisherMetadata")
	ProcEvtQuery                        = NewProc("wevtapi.dll", "EvtQuery")
	ProcEvtRender                       = NewProc("wevtapi.dll", "EvtRender")
	ProcEvtSeek                         = NewProc("wevtapi.dll", "EvtSeek")
	ProcEvtSubscribe                    = NewProc("wevtapi.dll", "EvtSubscribe")
	ProcEvtUpdateBookmark               = NewProc("wevtapi.dll", "EvtUpdateBookmark")
)
