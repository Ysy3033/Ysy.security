/* =========================================================
 *  Ysy.security - minifiltro de execução
 *
 *  Intercepta IRP_MJ_CREATE com FILE_EXECUTE, manda o caminho
 *  normalizado para o userland (Ysy.FilterClient.ps1) pela porta
 *  \YsyScanPort e nega a abertura quando a resposta é 'B'.
 *  Sem cliente conectado o filtro não interfere em nada.
 * ========================================================= */

#include <fltKernel.h>
#include <ntstrsafe.h>

#define YSY_PORT_NAME      L"\\YsyScanPort"
#define YSY_MAX_PATH       512
#define YSY_MSG_TIMEOUT_MS 2000

#define YSY_ALLOW ((USHORT)'A')
#define YSY_BLOCK ((USHORT)'B')

typedef struct _YSY_MESSAGE {
    USHORT Type;      /* 1 = consulta de execução */
    USHORT Verdict;   /* resposta: 'A' permite, 'B' bloqueia */
    ULONG  Pid;
    WCHAR  Path[YSY_MAX_PATH];
} YSY_MESSAGE, *PYSY_MESSAGE;

static PFLT_FILTER gFilterHandle;
static PFLT_PORT   gServerPort;
static PFLT_PORT   gClientPort;

static NTSTATUS YsyConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie,
                           PVOID ConnectionContext, ULONG SizeOfContext,
                           PVOID *ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);

    if (gClientPort != NULL) {
        return STATUS_ALREADY_REGISTERED;
    }
    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static VOID YsyDisconnect(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gClientPort != NULL) {
        FltCloseClientPort(gFilterHandle, &gClientPort);
        gClientPort = NULL;
    }
}

static NTSTATUS YsyMessage(PVOID ConnectionCookie, PVOID InputBuffer,
                           ULONG InputBufferSize, PVOID OutputBuffer,
                           ULONG OutputBufferSize, PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferSize);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferSize);
    UNREFERENCED_PARAMETER(ReturnOutputBufferLength);
    return STATUS_SUCCESS;
}

static FLT_PREOP_CALLBACK_STATUS YsyPreCreate(PFLT_CALLBACK_DATA Data,
                                             PCFLT_RELATED_OBJECTS FltObjects,
                                             PVOID *CompletionContext)
{
    ACCESS_MASK desired;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    YSY_MESSAGE msg;
    YSY_MESSAGE reply;
    ULONG replySize = sizeof(YSY_MESSAGE);
    LARGE_INTEGER timeout;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (gClientPort == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if ((desired & FILE_EXECUTE) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data,
                 FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                 &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    status = FltParseFileNameInformation(nameInfo);

    RtlZeroMemory(&msg, sizeof(msg));
    msg.Type = 1;
    msg.Pid  = FltGetRequestorProcessId(Data);
    if (NT_SUCCESS(status)) {
        RtlStringCchCopyNW(msg.Path, YSY_MAX_PATH, nameInfo->Name.Buffer,
                           nameInfo->Name.Length / sizeof(WCHAR));
    }
    FltReleaseFileNameInformation(nameInfo);

    if (msg.Path[0] == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&reply, sizeof(reply));
    timeout.QuadPart = -((LONGLONG)YSY_MSG_TIMEOUT_MS * 10000);
    status = FltSendMessage(gFilterHandle, &gClientPort, &msg, sizeof(msg),
                            &reply, &replySize, &timeout);

    if (NT_SUCCESS(status) && reply.Verdict == YSY_BLOCK) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS YsyUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
    }
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE, 0, YsyPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    YsyUnload
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject, &gRegistration, &gFilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
        return status;
    }

    RtlInitUnicodeString(&portName, YSY_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName,
                               OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                               NULL, sd);

    status = FltCreateCommunicationPort(gFilterHandle, &gServerPort, &oa, NULL,
                                       YsyConnect, YsyDisconnect, YsyMessage, 1);
    FltFreeSecurityDescriptor(sd);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
        return status;
    }

    status = FltStartFiltering(gFilterHandle);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
