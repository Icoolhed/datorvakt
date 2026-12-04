#Requires -Version 5.1
# Tar bort schemaläggningen. Utgångsläge och logg i state\ ligger kvar.
Get-ScheduledTask -TaskName 'Datorvakt*' -TaskPath '\' | Unregister-ScheduledTask -Confirm:$false
'Datorvakt är inte längre schemalagd.'
