import { AssessmentWorkspace } from "../../../components/assessment-workspace";

export default async function Page({ params }: { params: Promise<{ releaseId: string }> }) {
  const { releaseId } = await params;
  return <AssessmentWorkspace releaseId={releaseId}/>;
}
