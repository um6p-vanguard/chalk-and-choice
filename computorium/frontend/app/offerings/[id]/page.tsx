import { Foundation } from "../../../components/foundation";
export default async function OfferingPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <Foundation offeringId={id} />;
}
